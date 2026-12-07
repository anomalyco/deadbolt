//! The browser host across an update: a daemon it can't talk to, and its
//! own binary replaced under it while the browser keeps its port open.

use super::*;

/// A daemon of a newer protocol than this host: found, said once, and named
/// in what every request that needs it answers. Nothing is unlocked or opened.
#[test]
fn browser_host_names_a_daemon_newer_than_itself() {
    let a = Device::new();
    let newer = a.output(a.cmd(&["debug", "whoami"]).env(
        "DEADBOLT_TEST_PROTOCOL",
        (deadbolt_proto::daemon::PROTOCOL_VERSION + 1).to_string(),
    ));
    assert!(!newer.status.success());
    let pid = a.daemon_pid().unwrap();

    let mut host = Host::start(&a);
    let hello = host.ask(serde_json::json!({"type": "hello"}));
    assert_eq!(hello["type"], "hello", "{hello}");
    assert_eq!(hello["status"], "unavailable", "{hello}");
    assert!(
        hello
            .to_string()
            .contains("a newer Deadbolt daemon is running"),
        "{hello}"
    );
    // The extension asks again on `started`: once for this daemon, not on
    // every 2 s look at it.
    let pushed = host.pushed(Duration::from_secs(30)).expect("a push");
    assert_eq!(pushed["change"], "started", "{pushed}");
    if let Some(message) = host.pushed(Duration::from_secs(6)) {
        panic!("pushed {message}");
    }
    let reply = host.ask(serde_json::json!({"type": "unlock-prompt"}));
    assert_error(&reply, "failed");
    assert!(
        reply["message"]
            .as_str()
            .unwrap()
            .starts_with("a newer Deadbolt daemon is running"),
        "{reply}"
    );
    // Left running, as the terminal leaves it.
    assert_eq!(a.daemon_pid().unwrap(), pid);

    // Its way out, then a daemon this host speaks to: said, and usable.
    assert_eq!(a.run(&["debug", "daemon", "stop"]), "stopped\n");
    a.run(&["init", "--device-name", "alpha"]);
    eventually("the host to say a daemon is back", || {
        host.pushed(Duration::from_secs(1))
            .is_some_and(|m| m["change"] == "started")
    });
    let hello = host.ask(serde_json::json!({"type": "hello"}));
    assert_eq!(hello["status"], "ready", "{hello}");
    host.close();
}

/// A daemon of this protocol from another copy of the program. Where the
/// client can tell (macOS, by the daemon's code), the host talks only to its
/// own: it says the daemon is there once, and hello says why it's no use,
/// where the host used to sit on its first answer. Linux can't tell: a
/// hardened daemon's `/proc/<pid>/exe` is closed to its own user, so the
/// client goes by the user and the socket's directory, and the copy's host is
/// served like any other, with nothing to announce.
#[test]
fn browser_host_names_a_daemon_of_another_build() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let pid = a.daemon_pid().unwrap();
    let copy = a.path("bin/deadbolt");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
    std::fs::copy(BIN, &copy).unwrap();

    let mut host = Host::start_of(&a, &copy);
    if cfg!(target_os = "macos") {
        let pushed = host.pushed(Duration::from_secs(30)).expect("a push");
        assert_eq!(pushed["change"], "started", "{pushed}");
    }
    if let Some(message) = host.pushed(Duration::from_secs(6)) {
        panic!("pushed {message}");
    }
    let hello = host.ask(serde_json::json!({"type": "hello"}));
    if cfg!(target_os = "macos") {
        assert_eq!(hello["status"], "unavailable", "{hello}");
        assert!(
            hello.to_string().contains("not talking to the daemon"),
            "{hello}"
        );
    } else {
        assert_eq!(hello["status"], "ready", "{hello}");
    }
    assert_eq!(a.daemon_pid().unwrap(), pid);
    host.close();
}

/// `deadbolt update` renames a new binary over this one. The host a browser
/// started from the old one steps aside once no daemon is left to watch, so
/// the browser starts the new one; its stdin never closes.
#[test]
fn a_replaced_browser_host_exits_once_its_daemon_has_gone() {
    let a = Device::new();
    let copy = a.path("bin/deadbolt");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
    std::fs::copy(BIN, &copy).unwrap();
    // A host talks only to a daemon of its own binary: the copy's, throughout.
    let run = |args: &[&str]| {
        let out = a.output(&mut a.cmd_of(&copy, args));
        assert!(out.status.success(), "deadbolt {args:?} failed");
        String::from_utf8(out.stdout).unwrap()
    };
    run(&["init", "--device-name", "alpha"]);

    let mut host = Host::start_of(&a, &copy);
    let hello = host.ask(serde_json::json!({"type": "hello"}));
    assert_eq!(hello["status"], "ready", "{hello}");

    // Not replaced: a daemon stopping is no reason to go (it looks every 2 s).
    assert_eq!(run(&["debug", "daemon", "stop"]), "stopped\n");
    std::thread::sleep(Duration::from_secs(5));
    assert!(host.child.try_wait().unwrap().is_none(), "the host left");
    assert_error(
        &host.ask(serde_json::json!({"type": "list", "origin": "https://github.com"})),
        "locked",
    );

    // Replaced by rename, as the updater does it, with no daemon running.
    let next = a.path("bin/deadbolt.next");
    std::fs::copy(BIN, &next).unwrap();
    std::fs::rename(&next, &copy).unwrap();
    let Host {
        mut child, stdin, ..
    } = host;
    assert!(wait(&mut child, Duration::from_secs(20)).success());
    drop(stdin);
}
