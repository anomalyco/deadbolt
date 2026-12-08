//! The host across an update: a daemon of another protocol, a new extension
//! with no daemon to watch, and its own program replaced under it.

use super::*;
use watch::{Binary, End, program, refusing, registered_version};

/// A program no update touches.
fn untouched() -> Binary {
    Binary::at(std::path::PathBuf::from("/nonexistent/deadbolt"))
}

/// A daemon of a newer protocol, as the real one answers: it names itself to
/// `status` and refuses everything else.
fn newer_daemon(paths: &Paths) {
    let listener = tokio::net::UnixListener::bind(&paths.socket).unwrap();
    let Message::Ok {
        reply: Reply::Status(mut status),
    } = locked(paths, false)
    else {
        unreachable!()
    };
    status.protocol = crate::protocol::PROTOCOL_VERSION + 1;
    let status = Message::Ok {
        reply: Reply::Status(status),
    };
    let refused = Message::Error {
        code: ErrorCode::Version,
        message: "the daemon speaks a newer protocol".into(),
    };
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut asked = vec![0u8; 4096];
            let read = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut asked))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(0);
            let asked = String::from_utf8_lossy(&asked[..read]);
            let reply = if asked.contains("\"status\"") {
                &status
            } else {
                &refused
            };
            let line = deadbolt_client::encode_json(b"", reply, b"\n").unwrap();
            conn.write_all(&line).await.ok();
        }
    });
}

/// Registers an unpacked extension for `paths`, and returns how to write its
/// manifest's version.
fn registered_extension(dir: &std::path::Path, paths: &Paths) -> impl Fn(&str) + use<> {
    let ext = dir.join("extension-standalone");
    std::fs::create_dir(&ext).unwrap();
    std::fs::create_dir_all(paths.config.parent().unwrap()).unwrap();
    std::fs::write(
        &paths.config,
        format!("[[extensions]]\ndir = {:?}\n", ext.display().to_string()),
    )
    .unwrap();
    move |version: &str| {
        std::fs::write(
            ext.join("manifest.json"),
            format!(r#"{{"name":"Deadbolt","version":"{version}"}}"#),
        )
        .unwrap()
    }
}

/// Puts another file where `path` is, as an update does: a rename, so a new
/// inode under the same name.
fn replace(path: &std::path::Path) {
    let new = path.with_extension("new");
    std::fs::write(&new, b"the next build").unwrap();
    std::fs::rename(&new, path).unwrap();
}

struct Watcher {
    task: tokio::task::JoinHandle<End>,
    outbox: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    announce: Arc<Announce>,
    in_flight: InFlight,
}

fn start(paths: Paths, binary: Binary) -> Watcher {
    let (frames, outbox) = mpsc::channel(1024);
    let announce = Arc::new(Announce::new(false));
    let in_flight = InFlight::default();
    let task = tokio::spawn(watch(
        paths,
        frames,
        announce.clone(),
        Duration::from_millis(10),
        Duration::from_millis(20),
        binary,
        in_flight.clone(),
    ));
    Watcher {
        task,
        outbox,
        announce,
        in_flight,
    }
}

impl Watcher {
    /// What was pushed by `after`, the watch still running.
    async fn pushed(&mut self, after: Duration) -> Vec<Value> {
        tokio::time::sleep(after).await;
        let mut pushed = Vec::new();
        while let Ok(frame) = self.outbox.try_recv() {
            let body: Value = serde_json::from_slice(&frame[4..]).unwrap();
            pushed.push(body["change"].clone());
        }
        pushed
    }

    async fn ended(self) -> End {
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .expect("the watch didn't end")
            .unwrap()
    }
}

/// A daemon that refuses the watch for its protocol is said once, as a
/// `started`, however often the watch looks: the browser's hello then hears
/// which daemon it is instead of sitting on `locked`. One that only hangs up
/// before watching is still no change.
#[tokio::test]
async fn a_daemon_of_another_protocol_is_announced_once() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    newer_daemon(&paths);
    let mut watcher = start(paths.clone(), untouched());
    // Thirty looks at the 10 ms the watch waits between them.
    assert_eq!(
        watcher.pushed(Duration::from_millis(300)).await,
        ["started"]
    );
    assert!(
        *watcher.announce.lock().await,
        "a daemon this host can watch is news when it comes"
    );
    assert!(!watcher.task.is_finished());

    let (body, reached) = hello(&paths, true).await;
    assert!(!reached);
    let hello = json(&Envelope { id: None, body });
    assert_eq!(hello["status"], "unavailable");
    let detail = hello["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("a newer Deadbolt daemon is running"),
        "{detail}"
    );
    watcher.task.abort();

    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    fake_daemon(&paths, vec![vec![]], true);
    let mut watcher = start(paths, untouched());
    assert_eq!(
        watcher.pushed(Duration::from_millis(300)).await,
        Vec::<Value>::new()
    );
    assert!(!*watcher.announce.lock().await);
    watcher.task.abort();
}

/// A daemon of this protocol that follows the refused one is announced, and
/// a refusing daemon found after it is said again: once per daemon found.
#[tokio::test]
async fn each_refusing_daemon_found_is_announced() {
    let refused = || Message::Error {
        code: ErrorCode::Version,
        message: "the daemon speaks protocol 6".into(),
    };
    let watching = || Message::Change {
        change: Change::Watching,
    };
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    fake_daemon(
        &paths,
        vec![
            vec![refused()],
            vec![refused()],
            vec![watching()],
            vec![refused()],
            vec![refused()],
        ],
        false,
    );
    let mut watcher = start(paths, untouched());
    assert_eq!(
        watcher.pushed(Duration::from_millis(300)).await,
        // The refusal, the daemon it could watch, that one going, the next refusal.
        ["started", "started", "stopped", "started"]
    );
    watcher.task.abort();
}

/// The registered extension's manifest is read with no daemon to watch at
/// all, and with one that refuses the watch: `deadbolt update` replaced the
/// extension and started a daemon this host can't talk to, and the browser
/// still has to hear of the new files.
#[tokio::test]
async fn a_new_extension_is_announced_without_a_daemon_to_watch() {
    // Nothing at the socket.
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let write = registered_extension(dir.path(), &paths);
    write("0.0.0.283");
    let mut watcher = start(paths, untouched());
    assert_eq!(
        watcher.pushed(Duration::from_millis(100)).await,
        Vec::<Value>::new()
    );
    write("0.0.0.288");
    assert_eq!(
        next_frame(&mut watcher.outbox).await,
        Value::from("started")
    );
    assert_eq!(
        watcher.pushed(Duration::from_millis(100)).await,
        Vec::<Value>::new(),
        "one version, one word"
    );
    watcher.task.abort();

    // A daemon of another protocol.
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let write = registered_extension(dir.path(), &paths);
    write("0.0.0.283");
    newer_daemon(&paths);
    let mut watcher = start(paths, untouched());
    assert_eq!(
        watcher.pushed(Duration::from_millis(100)).await,
        ["started"],
        "the refusal"
    );
    write("0.0.0.288");
    assert_eq!(
        next_frame(&mut watcher.outbox).await,
        Value::from("started")
    );
    assert_eq!(
        watcher.pushed(Duration::from_millis(100)).await,
        Vec::<Value>::new()
    );
    watcher.task.abort();
}

/// An update replaced this host's program: with no daemon to watch, the
/// watch ends so the host exits and the browser starts the new one. Never
/// while the program is merely missing (an update part-way through), and
/// never while a daemon is being watched.
#[tokio::test]
async fn a_replaced_binary_ends_the_watch_once_no_daemon_is_watched() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let program = dir.path().join("deadbolt");
    std::fs::write(&program, b"this build").unwrap();
    let mut watcher = start(paths, Binary::at(program.clone()));
    assert_eq!(
        watcher.pushed(Duration::from_millis(100)).await,
        Vec::<Value>::new()
    );
    assert!(!watcher.task.is_finished(), "the same program");
    std::fs::remove_file(&program).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!watcher.task.is_finished(), "no program to start yet");
    std::fs::write(&program, b"the next build").unwrap();
    assert_eq!(watcher.ended().await, End::Replaced);

    // A watched daemon keeps the host: it works, whatever is on disk.
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let program = dir.path().join("deadbolt");
    std::fs::write(&program, b"this build").unwrap();
    fake_daemon(
        &paths,
        vec![vec![Message::Change {
            change: Change::Watching,
        }]],
        false,
    );
    let mut watcher = start(paths, Binary::at(program.clone()));
    // Watching by now.
    tokio::time::sleep(Duration::from_millis(100)).await;
    replace(&program);
    assert_eq!(
        watcher.pushed(Duration::from_millis(150)).await,
        Vec::<Value>::new()
    );
    assert!(!watcher.task.is_finished());
    assert!(!watcher.in_flight.leaving());
    watcher.task.abort();
}

/// An app update stops the daemon, replaces the program, then starts the
/// daemon again: one this old host could watch. The program is looked at
/// before the daemon is, so the host goes instead of settling in with it.
#[tokio::test]
async fn a_replaced_binary_never_meets_the_daemon_that_replaced_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let program = dir.path().join("deadbolt");
    std::fs::write(&program, b"this build").unwrap();
    let binary = Binary::at(program.clone());
    replace(&program);
    // The new build's daemon, of this protocol, already up.
    fake_daemon(
        &paths,
        vec![vec![Message::Change {
            change: Change::Watching,
        }]],
        false,
    );
    let mut watcher = start(paths, binary);
    assert_eq!(
        watcher.pushed(Duration::from_millis(100)).await,
        Vec::<Value>::new()
    );
    assert!(watcher.in_flight.leaving(), "the host is told to go");
    assert_eq!(watcher.ended().await, End::Replaced);

    // The same after a daemon it watched has gone: stopped, replaced, and
    // the next daemon is never looked for.
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let program = dir.path().join("deadbolt");
    std::fs::write(&program, b"this build").unwrap();
    fake_daemon(
        &paths,
        vec![
            vec![Message::Change {
                change: Change::Watching,
            }],
            vec![Message::Change {
                change: Change::Watching,
            }],
        ],
        false,
    );
    // Slow to look again, so the program is replaced between its two looks.
    let (frames, mut outbox) = mpsc::channel(1024);
    let task = tokio::spawn(watch(
        paths,
        frames,
        Arc::new(Announce::new(false)),
        Duration::from_millis(200),
        Duration::from_secs(60),
        Binary::at(program.clone()),
        InFlight::default(),
    ));
    assert_eq!(next_frame(&mut outbox).await, Value::from("stopped"));
    replace(&program);
    let end = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the watch didn't end")
        .unwrap();
    assert_eq!(end, End::Replaced);
    assert!(
        outbox.try_recv().is_err(),
        "the next daemon isn't announced"
    );
}

/// An install that is a link to a versioned file (Homebrew's): an update
/// points the link at the next version and leaves the old file where it
/// was. The host goes by the path it was started from, the link.
#[tokio::test]
async fn a_relinked_binary_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("deadbolt-1");
    let new = dir.path().join("deadbolt-2");
    std::fs::write(&old, b"this build").unwrap();
    std::fs::write(&new, b"the next build").unwrap();
    let link = dir.path().join("deadbolt");
    std::os::unix::fs::symlink(&old, &link).unwrap();

    // By the versioned file, as the system may name a running program:
    // nothing ever replaces it.
    let by_target = start(test_paths(dir.path()), Binary::at(old.clone()));
    let by_link = start(test_paths(dir.path()), Binary::at(link.clone()));
    let next = dir.path().join("deadbolt.next");
    std::os::unix::fs::symlink(&new, &next).unwrap();
    std::fs::rename(&next, &link).unwrap();
    assert_eq!(by_link.ended().await, End::Replaced);
    assert!(!by_target.task.is_finished());
    by_target.task.abort();

    // The path the browser started the host by wins when it's absolute.
    let exe = Some(old.clone());
    assert_eq!(
        program(Some(link.clone().into()), exe.clone()),
        Some(link.clone())
    );
    assert_eq!(program(Some("deadbolt".into()), exe.clone()), exe);
    assert_eq!(program(None, exe.clone()), exe);
    assert_eq!(program(None, None), None);
}

/// A daemon that isn't this host's own (another build's) is one it can't
/// watch, as one of another protocol is: announced by the same rule.
#[test]
fn an_unverified_daemon_refuses_the_watch() {
    assert!(refusing(&deadbolt_client::Error::UnverifiedDaemon(
        "the daemon (pid 1) runs another program".into()
    )));
    assert!(!refusing(&deadbolt_client::Error::Closed));
}

/// A config that registers no extension isn't read again until it changes.
#[test]
fn a_config_registering_no_extension_is_read_once() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    // No config at all: nothing to remember it by.
    assert_eq!(registered_version(&paths.config, None), (None, None));

    std::fs::create_dir_all(paths.config.parent().unwrap()).unwrap();
    std::fs::write(&paths.config, "").unwrap();
    let (version, unregistered) = registered_version(&paths.config, None);
    assert_eq!(version, None);
    assert!(unregistered.is_some());
    assert_eq!(
        registered_version(&paths.config, unregistered),
        (None, unregistered),
        "the same file"
    );

    // Registered now (a longer file): read, and read at every look after,
    // as its manifest may change without the config doing so.
    let write = registered_extension(dir.path(), &paths);
    write("0.0.0.288");
    assert_eq!(
        registered_version(&paths.config, unregistered),
        (Some("0.0.0.288".into()), None)
    );
}

/// The update's own daemon refuses the old host: the host leaves without a
/// word (the new one says hello itself), where an unchanged program would
/// have announced the refusal.
#[tokio::test]
async fn a_replaced_binary_refused_by_the_new_daemon_ends_the_watch() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let program = dir.path().join("deadbolt");
    std::fs::write(&program, b"this build").unwrap();
    let binary = Binary::at(program.clone());
    replace(&program);
    newer_daemon(&paths);
    let mut watcher = start(paths, binary);
    assert_eq!(
        watcher.pushed(Duration::from_millis(100)).await,
        Vec::<Value>::new()
    );
    assert_eq!(watcher.ended().await, End::Replaced);
}

/// A passkey ceremony or a request under way holds the exit: Touch ID may be
/// up for it. The watch ends once the last one is done.
#[tokio::test]
async fn a_replaced_binary_waits_for_work_under_way() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    let program = dir.path().join("deadbolt");
    std::fs::write(&program, b"this build").unwrap();
    let watcher = start(paths, Binary::at(program.clone()));
    let in_flight = watcher.in_flight.clone();
    let ceremony = in_flight.enter();
    let request = in_flight.enter();
    replace(&program);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!watcher.task.is_finished(), "two under way");
    drop(ceremony);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!watcher.task.is_finished(), "one under way");
    assert!(!in_flight.leaving(), "still reading");
    drop(request);
    assert_eq!(watcher.ended().await, End::Replaced);
    assert!(in_flight.leaving());
}

/// A request is under way from when it's read to when its answer is the
/// writer's, so a host told to leave never drops one: it stops reading
/// between requests, answers what it read, and `serve` ends with the
/// browser's pipe still open.
#[tokio::test]
async fn a_leaving_host_answers_what_it_read_then_stops_reading() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new(test_paths(dir.path()));
    let in_flight = host.serial.in_flight.clone();
    // A writer that is behind: the answer has nowhere to go yet.
    let (frames, mut outbox) = mpsc::channel(1);
    frames.send(Zeroizing::new(Vec::new())).await.unwrap();
    let (mut browser, input) = tokio::io::duplex(4096);
    let serve = host.serve(input, &frames);
    tokio::pin!(serve);
    // Answered without a daemon: the session isn't a UUID.
    let request = serde_json::json!({"id": 1, "type": "learn-delete", "session": "x"});
    browser.write_all(&framed(request)).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut serve)
            .await
            .is_err()
    );
    assert!(!in_flight.idle(), "answered, and not yet handed over");
    let leave = in_flight.leave_when_idle();
    tokio::pin!(leave);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut leave)
            .await
            .is_err(),
        "not from under an answer"
    );
    assert!(!in_flight.leaving());

    outbox.recv().await.unwrap();
    let (served, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(&mut serve, &mut leave)
    })
    .await
    .expect("the host didn't stop reading");
    served.unwrap();
    let answer: Value = serde_json::from_slice(&outbox.recv().await.unwrap()[4..]).unwrap();
    assert_eq!(answer["id"], 1, "{answer}");
    assert!(in_flight.idle() && in_flight.leaving());
    // The browser never hung up.
    browser
        .write_all(&framed(serde_json::json!({"id": 2, "type": "hello"})))
        .await
        .ok();
}

/// What a request answers with no daemon at the socket: `locked`, in the
/// words the extension knows not to answer by starting one.
#[tokio::test]
async fn a_request_with_no_daemon_says_it_isnt_running() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new(test_paths(dir.path()));
    let (frames, _outbox) = mpsc::channel(16);
    let list = serde_json::json!({"id": 1, "type": "list", "origin": "https://example.com"});
    let reply = host
        .answer(&serde_json::to_vec(&list).unwrap(), &frames)
        .await
        .unwrap();
    let reply = json(&reply);
    assert_eq!(reply["code"], "locked", "{reply}");
    assert_eq!(reply["message"], "Deadbolt isn't running", "{reply}");
    assert!(
        *host.serial.announce.lock().await,
        "the next daemon found is said"
    );
}

/// A ceremony counts as under way from its start to its answer, an abort
/// included, and so does each request answered in order.
#[tokio::test]
async fn ceremonies_and_requests_count_as_under_way() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(dir.path());
    // A daemon that takes the request and never answers.
    fake_daemon(&paths, vec![vec![]], false);
    let mut host = Host::new(paths);
    let in_flight = host.serial.in_flight.clone();
    assert!(in_flight.idle());
    let (frames, mut outbox) = mpsc::channel(16);
    let get = serde_json::json!({
        "id": "p1", "type": "passkey-get", "origin": "https://example.com",
        "ref": format!("{}:{}", "ab".repeat(32), "cd".repeat(16)),
        "challenge": "AAAAAAAAAAAAAAAAAAAAAA", "userVerification": "preferred",
    });
    assert!(
        host.answer(&serde_json::to_vec(&get).unwrap(), &frames)
            .await
            .is_none()
    );
    assert!(!in_flight.idle(), "Touch ID may be up");
    let cancel = serde_json::json!({"id": "c1", "type": "passkey-cancel", "request": "p1"});
    host.answer(&serde_json::to_vec(&cancel).unwrap(), &frames)
        .await
        .unwrap();
    outbox.recv().await.unwrap();
    for _ in 0..100 {
        if in_flight.idle() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(in_flight.idle(), "an aborted ceremony is done");
}
