use super::learn::{LEARN_READ, MAX_LEARN_LOGS};
use super::*;
use crate::protocol::{
    Change, ErrorCode, FormCard, FormIdentity, Message, Secret, SignIn, SiteStatus, SiteValues,
};
use deadbolt_proto::browser::{Account, Change as HostChange};
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod lifecycle;

pub(super) fn json(envelope: &Envelope) -> Value {
    let frame = encode(envelope).unwrap();
    let len = u32::from_ne_bytes(frame[..4].try_into().unwrap()) as usize;
    assert_eq!(len, frame.len() - 4);
    serde_json::from_slice(&frame[4..]).unwrap()
}

#[test]
fn replies_have_the_documented_shapes() {
    let fill = Envelope {
        id: Some("3".into()),
        body: Body::Fill {
            values: SiteValues {
                username: Some("octocat".into()),
                password: Some(Secret::new("hunter2")),
                totp: None,
            },
        },
    };
    assert_eq!(
        json(&fill),
        serde_json::json!({"id": "3", "type": "fill", "username": "octocat", "password": "hunter2"})
    );
    let list = Envelope {
        id: Some(2.into()),
        body: Body::List {
            site: "github.com".into(),
            accounts: vec![
                Account {
                    login: "a:b".into(),
                    vault: "personal".into(),
                    title: "GitHub".into(),
                    username: None,
                    has_password: true,
                    has_totp: false,
                    urls: vec!["https://github.com".into()],
                    sign_in: None,
                    recipe: None,
                },
                Account {
                    login: "a:c".into(),
                    vault: "personal".into(),
                    title: "GitHub".into(),
                    username: None,
                    has_password: false,
                    has_totp: false,
                    urls: vec!["https://github.com".into()],
                    sign_in: Some(SignIn {
                        provider: "google".into(),
                        account: Some("sam@example.com".into()),
                    }),
                    recipe: None,
                },
            ],
        },
    };
    assert_eq!(
        json(&list),
        serde_json::json!({"id": 2, "type": "list", "site": "github.com", "accounts": [
            {"ref": "a:b", "vault": "personal", "title": "GitHub", "hasPassword": true,
             "hasTotp": false, "urls": ["https://github.com"]},
            {"ref": "a:c", "vault": "personal", "title": "GitHub", "hasPassword": false,
             "hasTotp": false, "urls": ["https://github.com"],
             "signIn": {"provider": "google", "account": "sam@example.com"}}
        ]})
    );
    let changed = Envelope {
        id: None,
        body: Body::Changed {
            change: HostChange::Locked,
            touch_id_ready: false,
        },
    };
    assert_eq!(
        json(&changed),
        serde_json::json!({"type": "changed", "change": "locked"})
    );
    let error = refuse(Value::Null, Refusal::bad("nope"));
    assert_eq!(
        json(&error),
        serde_json::json!({"id": null, "type": "error", "code": "bad_request", "message": "nope"})
    );
    let check = Envelope {
        id: Some("4".into()),
        body: Body::Check {
            status: SiteStatus::Update,
            matches: vec!["a:b".into()],
        },
    };
    assert_eq!(
        json(&check),
        serde_json::json!({"id": "4", "type": "check", "status": "update", "matches": ["a:b"]})
    );
    let generate = Envelope {
        id: Some("5".into()),
        body: Body::Generate {
            password: Secret::new("Xk3!"),
            generated: "abc".into(),
        },
    };
    assert_eq!(
        json(&generate),
        serde_json::json!({"id": "5", "type": "generate", "password": "Xk3!", "generated": "abc"})
    );
}

#[test]
fn a_reply_over_the_browser_limit_becomes_an_error() {
    let big = Envelope {
        id: Some("1".into()),
        body: Body::List {
            site: "github.com".into(),
            accounts: (0..20_000)
                .map(|i| Account {
                    login: format!("{i:0>129}"),
                    vault: "personal".into(),
                    title: "GitHub".into(),
                    username: None,
                    has_password: true,
                    has_totp: false,
                    urls: vec![],
                    sign_in: None,
                    recipe: None,
                })
                .collect(),
        },
    };
    let reply = json(&big);
    assert_eq!(reply["type"], "error");
    assert_eq!(reply["code"], "failed");
    assert_eq!(reply["id"], "1");
}

#[test]
fn frames_fit_their_buffers_exactly() {
    let fill = Envelope {
        id: Some("3".into()),
        body: Body::Fill {
            values: SiteValues {
                username: None,
                password: Some(Secret::new("p".repeat(1000))),
                totp: None,
            },
        },
    };
    let frame = encode(&fill).unwrap();
    assert_eq!(frame.capacity(), frame.len());
}

#[test]
fn buckets_allow_a_burst_then_one_per_interval() {
    let start = Instant::now();
    let second = Duration::from_secs(1);
    let mut bucket = Bucket::new((3, second), start);
    assert!((0..3).all(|_| bucket.take(start)));
    assert!(!bucket.take(start));
    assert!(!bucket.take(start + second / 2));
    assert!(bucket.take(start + second));
    assert!(!bucket.take(start + second * 3 / 2));
    // A long pause refills to the burst, no more.
    let later = start + second * 100;
    assert!((0..3).all(|_| bucket.take(later)));
    assert!(!bucket.take(later));
    // Partial intervals carry over.
    assert!(!bucket.take(later + second * 7 / 10));
    assert!(bucket.take(later + second * 14 / 10));
    assert!(!bucket.take(later + second * 19 / 10));
    assert!(bucket.take(later + second * 2));
}

/// A fake daemon at `paths`: each connection gets the next of `script`'s
/// lines and is closed, round and round if `cycle`, else holding the
/// last connection open.
pub(super) fn fake_daemon(paths: &Paths, script: Vec<Vec<Message>>, cycle: bool) {
    let listener = tokio::net::UnixListener::bind(&paths.socket).unwrap();
    tokio::spawn(async move {
        let count = script.len();
        let mut held = Vec::new();
        for n in 0.. {
            if !cycle && n == count {
                break;
            }
            let (mut conn, _) = listener.accept().await.unwrap();
            // A real daemon answers a request, so wait for one before
            // answering: a client that checks the peer first (the client
            // library does, in a blocking task) must still find this end
            // open when it writes.
            _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                conn.read(&mut [0u8; 1024]),
            )
            .await;
            for message in &script[n % count] {
                let line = deadbolt_client::encode_json(b"", message, b"\n").unwrap();
                conn.write_all(&line).await.ok();
            }
            if !cycle && n + 1 == count {
                held.push(conn);
            }
        }
        std::future::pending::<()>().await;
        drop(held);
    });
}

pub(super) fn test_paths(dir: &std::path::Path) -> Paths {
    // The fake daemons below run in this process; the check the client
    // installs in production is for a real one.
    deadbolt_client::set_daemon_check(Box::new(|socket| {
        let daemon = deadbolt_client::peer::Peer::of(&socket).map_err(|e| e.to_string())?;
        (daemon.pid == std::process::id())
            .then_some(())
            .ok_or_else(|| format!("unexpected peer pid {}", daemon.pid))
    }));
    Paths {
        data: dir.join("data"),
        config: dir.join("config"),
        socket: dir.join("s"),
        lock: dir.join("lock"),
        log: dir.join("log"),
    }
}

async fn pushes(paths: Paths, announce: bool, run: Duration) -> (Vec<Value>, bool) {
    pushes_with(paths, announce, run, EXTENSION_POLL).await
}

async fn pushes_with(
    paths: Paths,
    announce: bool,
    run: Duration,
    versions: Duration,
) -> (Vec<Value>, bool) {
    let (frames, mut outbox) = mpsc::channel(1024);
    let announce = Arc::new(Announce::new(announce));
    let watcher = tokio::spawn(watch(
        paths,
        frames,
        announce.clone(),
        Duration::from_millis(10),
        versions,
        watch::Binary::current(),
        InFlight::default(),
    ));
    tokio::time::sleep(run).await;
    watcher.abort();
    let mut pushed = Vec::new();
    while let Ok(frame) = outbox.try_recv() {
        let body: Value = serde_json::from_slice(&frame[4..]).unwrap();
        pushed.push(body["change"].clone());
    }
    (pushed, *announce.lock().await)
}

/// The next change the watch pushed, waiting for it (up to five seconds).
async fn next_frame(outbox: &mut mpsc::Receiver<Zeroizing<Vec<u8>>>) -> Value {
    let frame = tokio::time::timeout(Duration::from_secs(5), outbox.recv())
        .await
        .expect("no frame")
        .expect("the watch stopped");
    let body: Value = serde_json::from_slice(&frame[4..]).unwrap();
    body["change"].clone()
}

#[tokio::test]
async fn a_daemon_that_goes_away_is_announced_when_back() {
    let watching = || Message::Change {
        change: Change::Watching,
    };
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    fake_daemon(
        &paths,
        vec![
            vec![
                watching(),
                Message::Change {
                    change: Change::Locked,
                },
            ],
            // `locked` asks the daemon's status for Touch ID; this one hangs up.
            vec![],
            vec![watching()],
        ],
        false,
    );
    let (pushed, announce) = pushes(paths, false, Duration::from_millis(300)).await;
    assert_eq!(pushed, ["locked", "stopped", "started"]);
    assert!(!announce);

    // Armed by a hello that found no daemon.
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    fake_daemon(&paths, vec![vec![watching()]], false);
    let (pushed, _) = pushes(paths, true, Duration::from_millis(300)).await;
    assert_eq!(pushed, ["started"]);
}

/// `deadbolt update` replaces a registered extension before it restarts the
/// daemon, but a package manager can replace it with nothing restarting:
/// the manifest watch says `started` then, so an open browser asks hello and
/// reloads onto the new files. A manifest that can't be read says nothing.
#[tokio::test]
async fn a_replaced_extensions_manifest_is_announced() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    fake_daemon(
        &paths,
        vec![vec![Message::Change {
            change: Change::Watching,
        }]],
        false,
    );
    let ext = dir.path().join("extension-standalone");
    std::fs::create_dir(&ext).unwrap();
    let write = |version: &str| {
        std::fs::write(
            ext.join("manifest.json"),
            format!(r#"{{"name":"Deadbolt","version":"{version}"}}"#),
        )
        .unwrap()
    };
    write("0.0.0.253");
    std::fs::create_dir_all(paths.config.parent().unwrap()).unwrap();
    std::fs::write(
        &paths.config,
        format!("[[extensions]]\ndir = {:?}\n", ext.display().to_string()),
    )
    .unwrap();

    let (frames, mut outbox) = mpsc::channel(1024);
    // Armed by the hello that found the daemon: said once it's watching.
    let announce = Arc::new(Announce::new(true));
    let watcher = tokio::spawn(watch(
        paths,
        frames,
        announce.clone(),
        Duration::from_millis(10),
        Duration::from_millis(20),
        watch::Binary::current(),
        InFlight::default(),
    ));
    assert_eq!(next_frame(&mut outbox).await, Value::from("started"));
    // Replaced while the daemon stays up, then half-written while a poll looks.
    write("0.0.0.254");
    assert_eq!(next_frame(&mut outbox).await, Value::from("started"));
    std::fs::write(ext.join("manifest.json"), "{").unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    write("0.0.0.255");
    assert_eq!(next_frame(&mut outbox).await, Value::from("started"));
    watcher.abort();
    assert!(
        outbox.try_recv().is_err(),
        "a manifest that can't be read says nothing"
    );
    assert!(!*announce.lock().await, "the daemon never restarted");
}

#[test]
fn refs_are_a_vault_id_and_an_item_id() {
    let vault = "ab".repeat(32);
    let item = "cd".repeat(16);
    let login = parse_ref(&format!("{vault}:{item}")).ok().unwrap();
    assert_eq!(login.to_string(), format!("{vault}:{item}"));
    for bad in [
        "",
        ":",
        &vault,
        &format!("{vault}:"),
        &format!("{vault}:{}", &item[2..]),
        &format!("{vault}:{vault}"),
        &format!("{item}:{vault}"),
        &format!("{}:{item}", vault.to_uppercase()),
        &format!("{vault}:{item}:{item}"),
    ] {
        assert!(parse_ref(bad).is_err(), "{bad:?}");
    }
}

/// A passkey ceremony waits on Touch ID beside other requests, and a
/// cancel stops it and answers it.
#[tokio::test]
async fn passkey_ceremonies_answer_when_done_and_can_be_cancelled() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    // A daemon that takes the request and never answers.
    fake_daemon(&paths, vec![vec![]], false);
    let mut host = Host::new(paths);
    let (frames, mut outbox) = mpsc::channel(16);
    let get = serde_json::json!({
        "id": "p1", "type": "passkey-get", "origin": "https://example.com",
        "ref": format!("{}:{}", "ab".repeat(32), "cd".repeat(16)),
        "challenge": "AAAAAAAAAAAAAAAAAAAAAA", "userVerification": "preferred",
    });
    let body = serde_json::to_vec(&get).unwrap();
    assert!(
        host.answer(&body, &frames).await.is_none(),
        "answered later"
    );
    let again = host.answer(&body, &frames).await.unwrap();
    assert_eq!(json(&again)["code"], "bad_request", "one per id");

    let cancel = br#"{"id": 9, "type": "passkey-cancel", "request": "p1"}"#;
    let cancelled = host.answer(cancel, &frames).await.unwrap();
    assert_eq!(
        json(&cancelled),
        serde_json::json!({"id": 9, "type": "passkey-cancelled", "found": true})
    );
    let frame = outbox.recv().await.unwrap();
    let answer: Value = serde_json::from_slice(&frame[4..]).unwrap();
    assert_eq!(
        answer,
        serde_json::json!({"id": "p1", "type": "error", "code": "cancelled",
                           "message": "the passkey request was cancelled"})
    );
    let none = host.answer(cancel, &frames).await.unwrap();
    assert_eq!(json(&none)["found"], false);
    assert!(outbox.try_recv().is_err());
}

/// Learning lines go to their session's own log, in order, readable by
/// this user only, without a daemon; a session id that isn't a UUID
/// never becomes a path.
#[tokio::test]
async fn learn_lines_append_to_the_sessions_log() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let mut host = Host::new(paths.clone());
    let (frames, _outbox) = mpsc::channel(16);
    let session = "0b5d3c1e-8f6a-4f3e-9a7b-1c2d3e4f5a6b";
    for seq in 1..=2 {
        let request = serde_json::json!({
            "id": seq, "type": "learn", "session": session,
            "line": {"event": "step", "seq": seq, "inputs": [{"type": "email"}]},
        });
        let reply = host
            .answer(&serde_json::to_vec(&request).unwrap(), &frames)
            .await
            .unwrap();
        assert_eq!(
            json(&reply),
            serde_json::json!({"id": seq, "type": "learned"})
        );
    }
    let log = paths.learn_dir().join(format!("{session}.jsonl"));
    let text = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1]["seq"], 2);
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&log), 0o600);
    assert_eq!(mode(&paths.learn_dir()), 0o700);

    for bad in [
        "../../etc/passwd",
        "0B5D3C1E-8F6A-4F3E-9A7B-1C2D3E4F5A6B",
        "",
    ] {
        let request = serde_json::json!({"id": 9, "type": "learn", "session": bad, "line": {}});
        let reply = host
            .answer(&serde_json::to_vec(&request).unwrap(), &frames)
            .await
            .unwrap();
        assert_eq!(json(&reply)["code"], "bad_request", "{bad:?}");
    }
    let line_not_object =
        br#"{"id": 10, "type": "learn", "session": "0b5d3c1e-8f6a-4f3e-9a7b-1c2d3e4f5a6b", "line": [1]}"#;
    let reply = host.answer(line_not_object, &frames).await.unwrap();
    assert_eq!(json(&reply)["code"], "bad_request");
    assert_eq!(std::fs::read_dir(paths.learn_dir()).unwrap().count(), 1);

    // The popup's Download reads it back, whole lines at a time, and Delete removes it.
    let ask = |request: Value| serde_json::to_vec(&request).unwrap();
    let read = host
        .answer(
            &ask(serde_json::json!({"id": 11, "type": "learn-read", "session": session})),
            &frames,
        )
        .await
        .unwrap();
    assert_eq!(
        json(&read),
        serde_json::json!({"id": 11, "type": "learn-text", "text": text, "next": null})
    );
    let big = serde_json::json!({"event": "timeline", "events": ["x".repeat(40 * 1024)]});
    for _ in 0..8 {
        assert!(learn(&paths, session, big.as_object().unwrap()).is_ok());
    }
    let (mut offset, mut whole) = (0u64, String::new());
    loop {
        let part = host
            .answer(&ask(serde_json::json!({"id": 12, "type": "learn-read", "session": session, "offset": offset})), &frames)
            .await
            .unwrap();
        let part = json(&part);
        let chunk = part["text"].as_str().unwrap();
        assert!(chunk.ends_with('\n') && chunk.len() as u64 <= LEARN_READ);
        whole.push_str(chunk);
        match part["next"].as_u64() {
            Some(next) => offset = next,
            None => break,
        }
    }
    assert!(offset > 0);
    assert_eq!(whole, std::fs::read_to_string(&log).unwrap());
    for (id, found) in [(13, true), (14, false)] {
        let reply = host
            .answer(
                &ask(serde_json::json!({"id": id, "type": "learn-delete", "session": session})),
                &frames,
            )
            .await
            .unwrap();
        assert_eq!(
            json(&reply),
            serde_json::json!({"id": id, "type": "learn-deleted", "found": found})
        );
    }
    assert!(!log.exists());
    let gone = host
        .answer(
            &ask(serde_json::json!({"id": 15, "type": "learn-read", "session": session})),
            &frames,
        )
        .await
        .unwrap();
    assert_eq!(json(&gone)["code"], "not_found");
    let escape = host
        .answer(&ask(serde_json::json!({"id": 16, "type": "learn-delete", "session": "../../etc/passwd"})), &frames)
        .await
        .unwrap();
    assert_eq!(json(&escape)["code"], "bad_request");
}

/// A new session's log prunes logs past 30 days and beyond the newest 50,
/// oldest first, and leaves the session already being written alone; the
/// directory is tightened to 0700 even when it was there.
#[tokio::test]
async fn learn_logs_are_pruned_when_a_session_starts() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let learn = paths.learn_dir();
    std::fs::create_dir_all(&learn).unwrap();
    std::fs::set_permissions(&learn, std::fs::Permissions::from_mode(0o755)).unwrap();
    let now = std::time::UNIX_EPOCH + Duration::from_secs(crate::config::now());
    let day = Duration::from_secs(24 * 60 * 60);
    let log = |i: u32| learn.join(format!("{i:08x}-0000-4000-8000-000000000000.jsonl"));
    // 12 logs, log(i) i days old, plus something that isn't a log.
    for i in 0..12 {
        let file = std::fs::File::create(log(i)).unwrap();
        file.set_modified(now - day * i - Duration::from_secs(60))
            .unwrap();
    }
    std::fs::write(learn.join("notes.txt"), "kept").unwrap();

    let mut host = Host::new(paths.clone());
    let (frames, _outbox) = mpsc::channel(16);
    let mut send = async |session: String| {
        let request = serde_json::json!({"id": 1, "type": "learn", "session": session, "line": {"event": "start"}});
        let reply = host
            .answer(&serde_json::to_vec(&request).unwrap(), &frames)
            .await
            .unwrap();
        assert_eq!(json(&reply)["type"], "learned");
    };
    // An ongoing session prunes nothing.
    send(log(9).file_stem().unwrap().to_str().unwrap().to_owned()).await;
    assert!(log(11).exists());
    let fresh = "0b5d3c1e-8f6a-4f3e-9a7b-1c2d3e4f5a6b";
    send(fresh.to_owned()).await;

    let mode = std::fs::metadata(&learn).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
    // Past 7 days: gone, though 10 weren't reached.
    let kept: Vec<u32> = (0..12).filter(|i| log(*i).exists()).collect();
    assert_eq!(kept, (0..7).chain([9]).collect::<Vec<_>>());
    assert!(learn.join(format!("{fresh}.jsonl")).exists());
    assert!(learn.join("notes.txt").exists());

    // Then at most 10, oldest first: 9 more recent ones push out the 7
    // left from before and the two oldest of them.
    let recent = |i: u32| learn.join(format!("{i:08x}-1111-4000-8000-000000000000.jsonl"));
    for i in 0..9u32 {
        let file = std::fs::File::create(recent(i)).unwrap();
        file.set_modified(now - Duration::from_secs(u64::from(9 - i)))
            .unwrap();
    }
    send("ffffffff-2222-4000-8000-000000000000".to_owned()).await;
    let logs = std::fs::read_dir(&learn)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == "jsonl")
        })
        .count();
    assert_eq!(logs, MAX_LEARN_LOGS);
    assert!((0..12).all(|i| i == 9 || !log(i).exists()));
    assert!(!recent(0).exists() && !recent(1).exists() && recent(2).exists());
    assert!(log(9).exists() && learn.join(format!("{fresh}.jsonl")).exists());
}

fn framed(request: Value) -> Vec<u8> {
    let body = serde_json::to_vec(&request).unwrap();
    let mut frame = u32::try_from(body.len()).unwrap().to_ne_bytes().to_vec();
    frame.extend(body);
    frame
}

/// A page flooding passkey calls keeps the daemon busy listing; another
/// tab's cancel is still answered at once.
#[tokio::test]
async fn a_cancel_is_not_stuck_behind_listing() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    // A daemon that takes every request and never answers.
    let listener = tokio::net::UnixListener::bind(&paths.socket).unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((conn, _)) = listener.accept().await {
            held.push(conn);
        }
    });
    let mut host = Host::new(paths);
    let (frames, mut outbox) = mpsc::channel(16);
    let (mut browser, input) = tokio::io::duplex(64 * 1024);
    let serving = tokio::spawn(async move { host.serve(input, &frames).await });

    let get = serde_json::json!({
        "id": "p1", "type": "passkey-get", "origin": "https://example.com",
        "ref": format!("{}:{}", "ab".repeat(32), "cd".repeat(16)),
        "challenge": "AAAAAAAAAAAAAAAAAAAAAA", "userVerification": "preferred",
    });
    browser.write_all(&framed(get)).await.unwrap();
    for n in 0..5 {
        let list =
            serde_json::json!({"id": n, "type": "passkey-list", "origin": "https://flood.example"});
        browser.write_all(&framed(list)).await.unwrap();
    }
    let cancel = serde_json::json!({"id": "c1", "type": "passkey-cancel", "request": "p1"});
    browser.write_all(&framed(cancel)).await.unwrap();

    let mut answers = Vec::new();
    for _ in 0..2 {
        let frame = tokio::time::timeout(Duration::from_secs(5), outbox.recv())
            .await
            .expect("the cancel is answered while listing waits")
            .unwrap();
        answers.push(serde_json::from_slice::<Value>(&frame[4..]).unwrap());
    }
    answers.sort_by_key(|a| a["id"].to_string());
    assert_eq!(answers[0]["type"], "passkey-cancelled");
    assert_eq!(answers[0]["found"], true);
    assert_eq!(answers[1]["code"], "cancelled");
    assert!(outbox.try_recv().is_err(), "the lists still wait");
    serving.abort();
}

/// `forms` lists metadata in the documented shape, and `fill-form`
/// passes on only well-formed requests and hands back the values.
#[tokio::test]
async fn forms_and_fill_form_have_the_documented_shapes() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let vault = "ab".repeat(32);
    let at = |item: &str| LoginRef {
        vault: vault.clone(),
        item: item.repeat(16),
    };
    let items = Message::Ok {
        reply: Reply::FormItems {
            identities: vec![FormIdentity {
                item: at("cd"),
                vault: "personal".into(),
                title: "Home".into(),
                summary: "Alex Mercer · 123 Main St, Brooklyn".into(),
                fields: vec!["given-name".into(), "city".into()],
            }],
            cards: vec![FormCard {
                item: at("ef"),
                vault: "personal".into(),
                title: "Visa •••• 4242".into(),
                brand: Some("Visa".into()),
                last4: "4242".into(),
                expiry: Some("2028-08".into()),
                cardholder: None,
                billing: Some(at("cd")),
                fields: vec!["number".into(), "expiry".into()],
            }],
            can_verify: true,
        },
    };
    let filled = Message::Ok {
        reply: Reply::FormFill {
            kind: deadbolt_proto::daemon::FormKind::Card,
            title: "Visa •••• 4242".into(),
            values: [("number".to_string(), Secret::new("4242424242424242"))].into(),
            verified: true,
        },
    };
    fake_daemon(&paths, vec![vec![items], vec![filled]], false);
    let mut host = Host::new(paths);
    let (frames, _outbox) = mpsc::channel(16);
    let mut ask = async |request: Value| {
        let body = serde_json::to_vec(&request).unwrap();
        json(&host.answer(&body, &frames).await.unwrap())
    };
    let origin = "https://shop.example.com";
    let home = format!("{vault}:{}", "cd".repeat(16));
    let visa = format!("{vault}:{}", "ef".repeat(16));
    assert_eq!(
        ask(
            serde_json::json!({"id": 1, "type": "forms", "origin": origin,
                               "kinds": ["card", "identity", "card"]})
        )
        .await,
        serde_json::json!({"id": 1, "type": "forms", "canVerify": true,
            "identities": [{"ref": home, "vault": "personal", "title": "Home",
                "summary": "Alex Mercer · 123 Main St, Brooklyn",
                "fields": ["given-name", "city"]}],
            "cards": [{"ref": visa, "vault": "personal", "title": "Visa •••• 4242",
                "brand": "Visa", "last4": "4242", "expiry": "2028-08", "billing": home,
                "fields": ["number", "expiry"]}]})
    );
    // Refused before the daemon hears of them.
    for bad in [
        serde_json::json!({"id": 2, "type": "forms", "origin": origin, "kinds": []}),
        serde_json::json!({"id": 2, "type": "forms", "origin": origin, "kinds": ["login"]}),
        serde_json::json!({"id": 2, "type": "forms", "origin": "null", "kinds": ["card"]}),
        serde_json::json!({"id": 2, "type": "forms", "origin": "http://shop.example.com", "kinds": ["card"]}),
        serde_json::json!({"id": 2, "type": "fill-form", "origin": origin, "ref": visa, "fields": []}),
        serde_json::json!({"id": 2, "type": "fill-form", "origin": origin, "ref": visa, "fields": ["pin"]}),
        serde_json::json!({"id": 2, "type": "fill-form", "origin": origin, "ref": visa, "fields": ["passport"]}),
        serde_json::json!({"id": 2, "type": "fill-form", "origin": origin, "ref": "x", "fields": ["number"]}),
    ] {
        assert_eq!(ask(bad.clone()).await["code"], "bad_request", "{bad}");
    }
    assert_eq!(
        ask(
            serde_json::json!({"id": 3, "type": "fill-form", "origin": origin,
                               "ref": visa, "fields": ["number", "number"]})
        )
        .await,
        serde_json::json!({"id": 3, "type": "fill-form", "verified": true,
                           "values": {"number": "4242424242424242"}})
    );
}

/// `save-form` creates an item through `item-new` or changes one listed
/// for forms through `item-set`, with the form fields normalized and
/// never a security code; anything else is refused before the daemon
/// hears of it.
#[tokio::test]
async fn save_form_creates_or_changes_an_identity_or_card() {
    use tokio::io::AsyncBufReadExt;
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let vault = "ab".repeat(32);
    let new_card = "ef".repeat(16);
    let listing = || Message::Ok {
        reply: Reply::FormItems {
            identities: Vec::new(),
            cards: vec![FormCard {
                item: LoginRef {
                    vault: vault.clone(),
                    item: new_card.clone(),
                },
                vault: "personal".into(),
                title: "Visa •••• 4242".into(),
                brand: Some("Visa".into()),
                last4: "4242".into(),
                expiry: Some("2028-08".into()),
                cardholder: None,
                billing: None,
                fields: vec!["number".into(), "expiry".into()],
            }],
            can_verify: true,
        },
    };
    let item = || Message::Ok {
        reply: Reply::Item {
            item: crate::protocol::ItemInfo {
                id: new_card.clone(),
                short: new_card[..4].into(),
                kind: "card".into(),
                label: "Visa •••• 4242".into(),
                detail: None,
                fields: Vec::new(),
                favorite: false,
                tags: Vec::new(),
                deleted_at: None,
            },
        },
    };
    // Answers each connection with the next reply, and keeps what it was asked.
    let script = vec![item(), listing(), listing(), item()];
    let asked = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let listener = tokio::net::UnixListener::bind(&paths.socket).unwrap();
    let kept = asked.clone();
    tokio::spawn(async move {
        for reply in script {
            let (conn, _) = listener.accept().await.unwrap();
            let (read, mut write) = conn.into_split();
            let mut line = String::new();
            tokio::io::BufReader::new(read)
                .read_line(&mut line)
                .await
                .unwrap();
            kept.lock()
                .unwrap()
                .push(serde_json::from_str(&line).unwrap());
            let reply = deadbolt_client::encode_json(b"", &reply, b"\n").unwrap();
            write.write_all(&reply).await.ok();
        }
    });
    let mut host = Host::new(paths);
    let (frames, _outbox) = mpsc::channel(16);
    let mut ask = async |request: Value| {
        let body = serde_json::to_vec(&request).unwrap();
        json(&host.answer(&body, &frames).await.unwrap())
    };
    let origin = "https://shop.example.com";
    let visa = format!("{vault}:{new_card}");
    for bad in [
        serde_json::json!({"id": 1, "type": "save-form", "origin": origin, "kind": "card",
                           "fields": {"number": "4242424242424242", "cvv": "123"}}),
        serde_json::json!({"id": 1, "type": "save-form", "origin": origin, "kind": "card",
                           "fields": {"number": "4242424242424242", "pin": "1234"}}),
        serde_json::json!({"id": 1, "type": "save-form", "origin": origin, "kind": "card",
                           "fields": {"expiry": "2028-08"}}),
        serde_json::json!({"id": 1, "type": "save-form", "origin": origin, "kind": "login",
                           "fields": {"username": "alex"}}),
        serde_json::json!({"id": 1, "type": "save-form", "origin": origin, "kind": "card", "ref": visa,
                           "fields": {"number": "4242424242424242"}}),
        serde_json::json!({"id": 1, "type": "save-form", "origin": origin, "kind": "identity", "ref": "x",
                           "fields": {"given-name": "Alex"}}),
        serde_json::json!({"id": 1, "type": "save-form", "origin": "null", "kind": "identity",
                           "fields": {"given-name": "Alex"}}),
    ] {
        assert_eq!(ask(bad.clone()).await["code"], "bad_request", "{bad}");
    }
    assert!(asked.lock().unwrap().is_empty());
    assert_eq!(
        ask(serde_json::json!({"id": 2, "type": "save-form", "origin": origin, "kind": "card",
            "fields": {"number": "4242 4242 4242 4242", "expiry": "08/28", "cardholder": "Alex Mercer"}}))
        .await,
        serde_json::json!({"id": 2, "type": "save-form", "ref": visa, "created": true})
    );
    assert_eq!(
        ask(
            serde_json::json!({"id": 3, "type": "save-form", "origin": origin, "kind": "card",
            "ref": visa, "fields": {"expiry": "2030-09"}})
        )
        .await,
        serde_json::json!({"id": 3, "type": "save-form", "ref": visa, "created": false})
    );
    let asked = asked.lock().unwrap();
    let commands: Vec<&str> = asked.iter().map(|r| r["cmd"].as_str().unwrap()).collect();
    assert_eq!(
        commands,
        ["item-new", "form-items", "form-items", "item-set"]
    );
    assert_eq!(asked[0]["kind"], "card");
    assert_eq!(
        asked[0]["fields"],
        serde_json::json!([
            {"name": "cardholder", "kind": null, "value": "Alex Mercer"},
            {"name": "expiry", "kind": null, "value": "2028-08"},
            {"name": "number", "kind": null, "value": "4242424242424242"},
        ])
    );
    assert_eq!(asked[3]["vault"], vault);
    assert_eq!(asked[3]["query"], serde_json::json!([new_card]));
    assert_eq!(
        asked[3]["fields"],
        serde_json::json!([{"name": "expiry", "kind": null, "value": "2030-09"}])
    );
}

/// Listing comes before anyone is asked, so it's limited like checks.
#[tokio::test]
async fn passkey_lists_are_rate_limited() {
    let dir = tempfile::tempdir().unwrap();
    // No daemon: each list that gets through says so.
    let mut host = Host::new(test_paths(dir.path()));
    let (frames, _outbox) = mpsc::channel(16);
    let list = br#"{"id": 1, "type": "passkey-list", "origin": "https://example.com"}"#;
    for _ in 0..passkeys::LISTS.0 {
        let answer = host.answer(list, &frames).await.unwrap();
        assert_eq!(json(&answer)["code"], "locked");
    }
    let answer = host.answer(list, &frames).await.unwrap();
    assert_eq!(json(&answer)["code"], "rate_limited");
}

/// What `unlock-prompt` opened the app for, in place of opening it.
static APP_OPENED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// `APP_OPENED` is one counter for the two tests that open the app, which
/// run at once: they take turns, so neither counts the other's.
static OPENING: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

fn open_no_app(_: &Paths) -> std::io::Result<()> {
    APP_OPENED.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

/// The status of a set-up, locked daemon serving `paths`' store, whose
/// Touch ID is ready or not.
fn locked(paths: &Paths, touch_id_ready: bool) -> Message {
    Message::Ok {
        reply: Reply::Status(Box::new(crate::protocol::Status {
            pid: 1,
            version: client::version(),
            protocol: crate::protocol::PROTOCOL_VERSION,
            program: None,
            home: paths.data.display().to_string(),
            initialized: true,
            unlocked: false,
            locks_in_secs: None,
            unlock_timeout_secs: None,
            lock_on_sleep: true,
            lock_on_screen_lock: true,
            breach_checks_enabled: false,
            clipboard_clear_secs: 30,
            auto_approve_vaults: vec![],
            device: None,
            vaults: vec![],
            peers_online: 0,
            peers: 0,
            touch_id_available: touch_id_ready,
            enclave_available: touch_id_ready,
            unlock_method: if touch_id_ready {
                crate::protocol::UnlockMethod::TouchId
            } else {
                crate::protocol::UnlockMethod::Passphrase
            },
            passphrase_after_secs: touch_id_ready
                .then_some(crate::protocol::DEFAULT_TOUCH_ID_PASSPHRASE_AFTER_SECS),
            touch_id_enabled: touch_id_ready,
            touch_id_ready,
            touch_id_reset: false,
            quick_unlock_ready: touch_id_ready,
            quick_unlock_reset: false,
            v1_store: false,
            caller: crate::protocol::CallerInfo::unverified("test"),
            update: None,
            telemetry_endpoint: None,
            telemetry_dropped: 0,
        })),
    }
}

/// Hello says when Touch ID can unlock the locked vault, which is what the
/// menu's "Unlock Deadbolt · Touch ID" row reads.
#[tokio::test]
async fn hello_says_touch_id_is_ready() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    fake_daemon(&paths, vec![vec![locked(&paths, true)]], false);
    let (body, reached) = hello(&paths, true).await;
    assert!(reached);
    let hello = json(&Envelope { id: None, body });
    assert_eq!(hello["status"], "locked");
    assert_eq!(hello["touchIdReady"], true);
    assert!(
        hello["capabilities"]
            .as_array()
            .unwrap()
            .contains(&"unlock-prompt".into())
    );
}

/// Hello names the unpacked extension `deadbolt update` keeps current, so it
/// reloads after an update: the registered directory's manifest version, and
/// nothing when none is registered or its manifest can't be read.
#[tokio::test]
async fn hello_names_the_registered_extensions_version() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    fake_daemon(
        &paths,
        vec![vec![locked(&paths, false)], vec![locked(&paths, false)]],
        false,
    );
    let (body, _) = hello(&paths, true).await;
    assert_eq!(
        json(&Envelope { id: None, body })["extensionVersion"],
        Value::Null
    );

    let ext = dir.path().join("extension-standalone");
    std::fs::create_dir(&ext).unwrap();
    std::fs::write(
        ext.join("manifest.json"),
        r#"{"name":"Deadbolt","version":"0.0.0.253","version_name":"0.0.0-dev-253"}"#,
    )
    .unwrap();
    std::fs::create_dir_all(paths.config.parent().unwrap()).ok();
    std::fs::write(
        &paths.config,
        format!("[[extensions]]\ndir = {:?}\n", ext.display().to_string()),
    )
    .unwrap();
    let (body, _) = hello(&paths, true).await;
    assert_eq!(
        json(&Envelope { id: None, body })["extensionVersion"],
        "0.0.0.253"
    );
}

/// "Open Deadbolt" brings the window forward, and shares the unlock
/// prompt's burst: both start or raise the app.
#[tokio::test]
async fn open_app_brings_the_window_forward() {
    let _turn = OPENING.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let mut host = Host::new(paths);
    host.serial.open_app = Some(open_no_app);
    let (frames, _outbox) = mpsc::channel(16);
    let before = APP_OPENED.load(Ordering::SeqCst);
    let body = br#"{"id": 1, "type": "open-app"}"#;
    let answer = host.answer(body, &frames).await.unwrap();
    assert_eq!(
        json(&answer),
        serde_json::json!({"id": 1, "type": "open-app"})
    );
    assert_eq!(APP_OPENED.load(Ordering::SeqCst) - before, 1);
    for _ in 1..UNLOCKS.0 {
        let _ = host.answer(body, &frames).await.unwrap();
    }
    let answer = host.answer(body, &frames).await.unwrap();
    assert_eq!(json(&answer)["code"], "rate_limited");
}

/// `unlock-prompt` unlocks with Touch ID when it's ready, opens the app
/// for the passphrase when it isn't or Touch ID failed, and opens nothing
/// when the user cancelled Touch ID.
#[tokio::test]
async fn unlock_prompt_asks_touch_id_else_opens_the_app() {
    let _turn = OPENING.lock().await;
    fn biometric(paths: &Paths, outcome: Message) -> Vec<Vec<Message>> {
        vec![vec![locked(paths, true)], vec![outcome]]
    }
    fn refused(code: ErrorCode) -> Message {
        Message::Error {
            code,
            message: "no".into(),
        }
    }
    // Each daemon's script, for the store its test directory holds.
    type Script = fn(&Paths) -> Vec<Vec<Message>>;
    let cases: [(Script, Value, usize); 5] = [
        (
            |paths| biometric(paths, Message::Ok { reply: Reply::Done }),
            serde_json::json!({"id": 1, "type": "unlock-prompt", "app": false}),
            0,
        ),
        (
            |paths| biometric(paths, refused(ErrorCode::Cancelled)),
            serde_json::json!({"id": 1, "type": "error", "code": "cancelled",
                               "message": "Touch ID was cancelled"}),
            0,
        ),
        // Left unanswered for a minute: the daemon calls that a cancel, and
        // nothing comes forward for a user who walked away.
        (
            |paths| {
                biometric(
                    paths,
                    Message::Error {
                        code: ErrorCode::Cancelled,
                        message: crate::daemon::biometric::UnlockError::TimedOut.to_string(),
                    },
                )
            },
            serde_json::json!({"id": 1, "type": "error", "code": "cancelled",
                               "message": "Touch ID was cancelled"}),
            0,
        ),
        (
            |paths| biometric(paths, refused(ErrorCode::Failed)),
            serde_json::json!({"id": 1, "type": "unlock-prompt", "app": true}),
            1,
        ),
        (
            |paths| vec![vec![locked(paths, false)]],
            serde_json::json!({"id": 1, "type": "unlock-prompt", "app": true}),
            1,
        ),
    ];
    for (script, want, opened) in cases {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        fake_daemon(&paths, script(&paths), false);
        let mut host = Host::new(paths);
        host.serial.open_app = Some(open_no_app);
        let (frames, _outbox) = mpsc::channel(16);
        let before = APP_OPENED.load(Ordering::SeqCst);
        let body =
            serde_json::to_vec(&serde_json::json!({"id": 1, "type": "unlock-prompt"})).unwrap();
        assert_eq!(json(&host.answer(&body, &frames).await.unwrap()), want);
        assert_eq!(APP_OPENED.load(Ordering::SeqCst) - before, opened, "{want}");
    }
}

/// Signals must not write unchanged metadata, and one deleted credential must
/// not prevent the remaining account credentials from being reconciled.
#[tokio::test]
async fn passkey_signals_skip_noops_and_concurrent_deletes() {
    use crate::protocol::{ErrorCode, FieldInfo, ItemInfo, LoginRef, SitePasskey};
    use deadbolt_proto::browser::CredentialSignal;
    use tokio::io::AsyncBufReadExt;
    let vault = "a".repeat(64);
    let reference = |n: u8| LoginRef {
        vault: vault.clone(),
        item: format!("{n:032x}"),
    };
    let listing = |count| Message::Ok {
        reply: Reply::Passkeys {
            rp_id: "example.com".into(),
            can_verify: false,
            can_verify_passphrase: false,
            passkeys: (1..=count)
                .map(|n| SitePasskey {
                    passkey: reference(n),
                    vault: "Personal".into(),
                    credential_id: format!("YQ{n}"),
                    username: None,
                    created: None,
                })
                .collect(),
        },
    };
    let item = |n: u8, display: bool| {
        let mut fields = vec![
            ("rp-id", "example.com".to_string()),
            ("credential-id", format!("YQ{n}")),
            ("user-handle", "dXNlcg".to_string()),
            ("username", "Alex".to_string()),
        ];
        if display {
            fields.push(("display-name", "Old".to_string()));
        }
        Message::Ok {
            reply: Reply::Item {
                item: ItemInfo {
                    id: reference(n).item,
                    short: "0001".into(),
                    kind: "passkey".into(),
                    label: "Example".into(),
                    detail: None,
                    favorite: false,
                    tags: vec![],
                    deleted_at: None,
                    fields: fields
                        .into_iter()
                        .map(|(name, value)| FieldInfo {
                            name: name.into(),
                            kind: "text".into(),
                            value,
                        })
                        .collect(),
                },
            },
        }
    };
    let missing = || Message::Error {
        code: ErrorCode::NotFound,
        message: "item not found".into(),
    };
    let done = || Message::Ok { reply: Reply::Done };
    for script in [
        vec![("passkey-list", listing(1)), ("item-get", item(1, false))],
        vec![
            ("passkey-list", listing(1)),
            ("item-get", item(1, true)),
            ("item-set", done()),
        ],
        vec![
            ("passkey-list", listing(2)),
            ("item-get", missing()),
            ("item-get", item(2, true)),
            ("item-set", done()),
        ],
        vec![
            ("passkey-list", listing(2)),
            ("item-get", item(1, true)),
            ("item-set", missing()),
            ("item-get", item(2, true)),
            ("item-set", done()),
        ],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let listener = tokio::net::UnixListener::bind(&paths.socket).unwrap();
        let server = tokio::spawn(async move {
            for (expected, reply) in script {
                let (conn, _) = listener.accept().await.unwrap();
                let (read, mut write) = conn.into_split();
                let mut line = String::new();
                tokio::io::BufReader::new(read)
                    .read_line(&mut line)
                    .await
                    .unwrap();
                let command: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(command["cmd"], expected);
                if expected == "item-set" {
                    assert_eq!(command["fields"], serde_json::json!([]));
                    assert_eq!(command["unset"], serde_json::json!(["display-name"]));
                }
                let bytes = deadbolt_client::encode_json(b"", &reply, b"\n").unwrap();
                write.write_all(&bytes).await.unwrap();
            }
        });
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            passkeys::signal(
                &paths,
                "https://example.com",
                CredentialSignal::Details {
                    rp_id: "example.com".into(),
                    user_id: "dXNlcg".into(),
                    name: "Alex".into(),
                    display_name: "".into(),
                },
            ),
        )
        .await
        .unwrap();
        assert!(matches!(result, Ok(Body::PasskeySignal)));
        server.await.unwrap();
    }
}

#[tokio::test]
async fn diagnostics_are_one_way_even_before_hello() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let mut host = Host::new(paths.clone());
    host.serial.require_profile = true;
    let (frames, mut outbox) = mpsc::channel(4);
    let mut input = Vec::new();
    for body in [
        r#"{"type":"diag","data":{"event":"fill_refused","surface":"inline","reason":"locked"}}"#,
        r#"{"type":"diag","data":{"event":"bad"}}"#,
        r#"{"type":"list","id":17,"origin":"https://example.test"}"#,
    ] {
        input.extend_from_slice(&(body.len() as u32).to_ne_bytes());
        input.extend_from_slice(body.as_bytes());
    }
    host.serve(input.as_slice(), &frames).await.unwrap();
    let frame = outbox.try_recv().unwrap();
    let reply: Value = serde_json::from_slice(&frame[4..]).unwrap();
    assert_eq!(reply["id"], 17);
    assert_eq!(reply["code"], "not_enrolled");
    assert!(outbox.try_recv().is_err());
    assert!(!paths.log.with_file_name("extension.log").exists());
}
