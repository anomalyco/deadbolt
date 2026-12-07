//! The host across an update: a daemon of another protocol, a new extension
//! with no daemon to watch, and its own program replaced under it.

use super::*;
use watch::{Binary, End};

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

    let (body, reached) = hello(&paths).await;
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
    replace(&program);
    assert_eq!(
        watcher.pushed(Duration::from_millis(150)).await,
        Vec::<Value>::new()
    );
    assert!(!watcher.task.is_finished());
    watcher.task.abort();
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
    let ceremony = watcher.in_flight.enter();
    let request = watcher.in_flight.enter();
    replace(&program);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!watcher.task.is_finished(), "two under way");
    drop(ceremony);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!watcher.task.is_finished(), "one under way");
    drop(request);
    assert_eq!(watcher.ended().await, End::Replaced);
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
