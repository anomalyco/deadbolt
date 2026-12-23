//! End-to-end tests: each device is a separate set of directories with its
//! own daemon process, networking over localhost only.

// The daemon reads the test switches these set (`DEADBOLT_NET`,
// `DEADBOLT_KDF`, `DEADBOLT_TEST_*`) only in a debug build.
#![cfg(test)]
#![cfg(debug_assertions)]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use keepass::{Database, DatabaseKey};

const BIN: &str = env!("CARGO_BIN_EXE_deadbolt");
const PASSPHRASE: &str = "correct horse";

struct Device {
    dir: tempfile::TempDir,
}

impl Device {
    fn new() -> Self {
        Self {
            dir: tempfile::Builder::new().prefix("db").tempdir().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = self.cmd_of(BIN.as_ref(), args);
        cmd.env("DEADBOLT_UI_BIN", self.path("no-ui"));
        cmd
    }

    /// `cmd` with another copy of deadbolt.
    fn cmd_of(&self, program: &std::path::Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env("DEADBOLT_HOME", self.path("home"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            // `deadbolt app` writes a desktop entry here, never the real one.
            .env("XDG_DATA_HOME", self.path("data"))
            .env_remove("DEADBOLT_TEST_UI")
            // Never discover a real Deadbolt.app in /Applications or
            // ~/Applications while running update tests.
            .env("DEADBOLT_TEST_APPLICATIONS_DIR", self.path("applications"))
            .env_remove("DEADBOLT_KDBX_PASSPHRASE")
            .env("DEADBOLT_NET", "local")
            .env("DEADBOLT_KDF", "fast")
            // A browser host serves a test's requests without a profile
            // (`cli/enroll.rs` tests the one that needs it).
            .env("DEADBOLT_TEST_UNPROFILED_HOST", "1")
            .env("DEADBOLT_TEST_CONSOLE_UNLOCKED", "1")
            .env("DEADBOLT_PASSPHRASE", PASSPHRASE)
            // Never the real 1Password CLI: a test writes a fake one here.
            .env("DEADBOLT_OP", self.path("op"))
            .env_remove("DEADBOLT_TEST_VERSION")
            .env_remove("DEADBOLT_TEST_PROTOCOL")
            .env_remove("DEADBOLT_UPDATE_CHECK_CHANNEL")
            .env_remove("DEADBOLT_NO_UPDATE_CHECK")
            .env_remove("DEADBOLT_NPM_REGISTRY_URL")
            .env_remove("RUST_LOG")
            // The daemon stops once this test binary is gone, however it
            // ended, rather than living on under launchd.
            .env("DEADBOLT_TEST_PARENT_PID", std::process::id().to_string())
            .stdin(Stdio::null());
        cmd
    }

    /// Sends SIGTERM to whatever holds this device's daemon lock
    /// (`run/deadbolt<suffix>/daemon.lock`): the cleanup for a daemon
    /// `debug daemon stop` couldn't reach.
    fn terminate_daemon(&self) {
        let Ok(dirs) = std::fs::read_dir(self.path("run")) else {
            return;
        };
        for lock in dirs.flatten().map(|dir| dir.path().join("daemon.lock")) {
            #[cfg(unix)]
            {
                if !lock.exists() {
                    continue;
                }
                let Ok(out) = Command::new("lsof").arg("-t").arg(&lock).output() else {
                    continue;
                };
                let pids = String::from_utf8_lossy(&out.stdout)
                    .split_whitespace()
                    .filter_map(|pid| pid.parse::<i32>().ok())
                    .filter(|pid| u32::try_from(*pid).ok() != Some(std::process::id()))
                    .filter_map(rustix::process::Pid::from_raw)
                    .collect::<Vec<_>>();
                for pid in pids {
                    eprintln!(
                        "test cleanup: terminating daemon pid {}",
                        pid.as_raw_nonzero()
                    );
                    if let Err(error) =
                        rustix::process::kill_process(pid, rustix::process::Signal::TERM)
                    {
                        eprintln!("test cleanup could not terminate it: {error}");
                    }
                }
            }
            #[cfg(not(unix))]
            let _ = lock;
        }
    }

    fn output(&self, cmd: &mut Command) -> Output {
        // A program a test just wrote (a copy of deadbolt, a stand-in) is
        // busy while another test's child, forked meanwhile, holds it open.
        let mut tries = 0;
        let output = loop {
            match cmd.output() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 50 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
                result => break result.unwrap(),
            }
        };
        eprintln!(
            "$ {:?}\n{}{}",
            cmd.get_args().collect::<Vec<_>>(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn try_run(&self, args: &[&str]) -> Output {
        self.output(&mut self.cmd(args))
    }

    fn run(&self, args: &[&str]) -> String {
        let output = self.try_run(args);
        assert!(output.status.success(), "deadbolt {args:?} failed");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Runs with `input` on stdin.
    fn try_run_stdin(&self, args: &[&str], input: &str) -> Output {
        self.with_stdin(self.cmd(args), input)
    }

    fn with_stdin(&self, mut cmd: Command, input: &str) -> Output {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        eprintln!(
            "$ {:?} < {input:?}\n{}{}",
            cmd.get_args().collect::<Vec<_>>(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    /// Fails and returns stderr.
    fn fail(&self, args: &[&str]) -> String {
        let output = self.try_run(args);
        assert!(!output.status.success(), "deadbolt {args:?} succeeded");
        String::from_utf8(output.stderr).unwrap()
    }

    fn daemon_pid(&self) -> Option<String> {
        let out = self.try_run(&["debug", "daemon", "status"]);
        let out = String::from_utf8(out.stdout).unwrap();
        out.strip_prefix("running pid ")
            .map(|rest| rest.split_whitespace().next().unwrap().to_string())
    }

    /// The lock state `debug daemon status` shows under its first line.
    fn state(&self) -> String {
        let out = self.run(&["debug", "daemon", "status"]);
        out.lines().nth(1).unwrap_or_default().to_string()
    }

    /// The daemon's log: `<state>/deadbolt<suffix>/daemon.log`, whose suffix
    /// the store home's hash decides.
    fn log_path(&self) -> Option<PathBuf> {
        let dirs = std::fs::read_dir(self.path("state")).ok()?;
        dirs.flatten()
            .map(|dir| dir.path().join("daemon.log"))
            .find(|path| path.exists())
    }

    fn log(&self) -> String {
        self.log_path()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .unwrap_or_default()
    }

    /// Device names listed by `devices`.
    fn devices(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .run(&["devices"])
            .lines()
            .map(|line| line.split('\t').next().unwrap().to_string())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        match self.cmd(&["debug", "daemon", "stop"]).output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                eprintln!(
                    "test cleanup could not stop daemon: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                self.terminate_daemon();
            }
            Err(error) => {
                eprintln!("test cleanup could not stop daemon: {error}");
                self.terminate_daemon();
            }
        }
        if std::thread::panicking() {
            eprintln!(
                "--- daemon log {}\n{}",
                self.dir.path().display(),
                self.log()
            );
        }
    }
}

/// A daemon whose test is gone (killed before its cleanup ran) stops
/// itself rather than living on under launchd.
#[test]
fn a_daemon_whose_test_is_gone_stops_itself() {
    let a = Device::new();
    let mut gone = Command::new("true").spawn().unwrap();
    gone.wait().unwrap();
    let mut daemon = a
        .cmd(&["daemon"])
        .env("DEADBOLT_TEST_PARENT_PID", gone.id().to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = daemon.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            drop(daemon.kill());
            drop(daemon.wait());
            panic!("the daemon outlived its test");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    // Run directly, the daemon logs to stderr rather than its log file.
    let mut log = String::new();
    daemon
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut log)
        .unwrap();
    assert!(status.success(), "{status:?}\n{log}");
    assert!(log.contains("test process gone; stopping"), "{log}");
}

fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn wait(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() > deadline {
            if let Err(error) = child.kill() {
                eprintln!("test cleanup could not kill timed-out process: {error}");
            }
            panic!("process timed out");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Python relaying stdin to the Unix socket `argv[1]` and its replies to
/// stdout; stdin's end shuts the socket's write side, as a client hanging up.
const SOCKET_BRIDGE: &str = r#"
import socket, sys, threading
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
def send():
    for line in iter(sys.stdin.buffer.readline, b""):
        s.sendall(line)
    s.shutdown(socket.SHUT_WR)
threading.Thread(target=send, daemon=True).start()
for chunk in iter(lambda: s.recv(65536), b""):
    sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()
"#;

/// Starts `deadbolt devices add` on `inviter` (into `vault`): the process,
/// its stdout lines after the code, and the code.
fn start_add(inviter: &Device, vault: Option<&str>) -> (Child, mpsc::Receiver<String>, String) {
    let mut args = vec!["devices", "add"];
    if let Some(vault) = vault {
        args.extend(["--vault", vault]);
    }
    let mut child = inviter
        .cmd(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    let line = rx.recv_timeout(Duration::from_secs(30)).expect("no code");
    let code = line
        .strip_prefix("Code: ")
        .expect("a code line")
        .to_string();
    assert_eq!(code.split('-').count(), 4, "{code}");
    (child, rx, code)
}

/// Waits for `devices add` to finish and returns its stderr.
fn finish_add(mut child: Child) -> (std::process::ExitStatus, String) {
    let status = wait(&mut child, Duration::from_secs(30));
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    eprintln!("devices add stderr:\n{err}");
    (status, err)
}

/// `inviter` runs `deadbolt devices add`, `new` runs `deadbolt join <code>`.
fn pair(inviter: &Device, new: &Device, device_name: &str, vault: Option<&str>) {
    let (child, rx, code) = start_add(inviter, vault);
    let out = new.run(&["join", &code, "--device-name", device_name]);
    assert!(out.starts_with("✓ joined \""), "{out}");
    let (status, err) = finish_add(child);
    assert!(status.success(), "devices add failed");
    assert!(err.contains(&format!("run: deadbolt join {code}")), "{err}");
    let joined = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(
        joined.starts_with(&format!("✓ {device_name} joined ")),
        "{joined}"
    );
}

#[test]
fn init_vaults_and_locking() {
    let a = Device::new();
    // Each new vault prints its recovery kit once: 24 words and the vault id.
    let kit = |out: String, first: &str| {
        assert!(out.starts_with(first), "{out}");
        assert!(out.contains("Recovery kit"), "{out}");
        assert!(out.contains("24. "), "{out}");
    };
    kit(
        a.run(&["init", "--device-name", "alpha"]),
        "created vault personal (default)\n",
    );
    kit(a.run(&["init", "work"]), "created vault work\n");
    assert!(!a.try_run(&["init", "work"]).status.success());
    assert!(!a.try_run(&["init", "Bad Name"]).status.success());

    let ls = a.run(&["vault", "ls"]);
    let lines: Vec<&str> = ls.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("personal\t") && lines[0].ends_with("\tdefault"));
    assert!(lines[1].starts_with("work\t") && lines[1].ends_with("1 device"));

    a.run(&["vault", "default", "work"]);
    a.run(&["vault", "rename", "work", "job"]);
    let ls = a.run(&["vault", "ls"]);
    assert!(ls.contains("job\t") && ls.lines().nth(1).unwrap().ends_with("default"));
    assert_eq!(a.devices(), ["alpha"]);
    assert!(
        a.run(&["devices", "-v", "personal"])
            .contains("this device")
    );

    assert_eq!(a.state(), "unlocked");

    // Locked: without a terminal, commands fail with exit code 3 instead of
    // unlocking inline, even with DEADBOLT_PASSPHRASE set.
    assert_eq!(a.run(&["lock"]), "locked\n");
    assert_eq!(a.state(), "locked");
    let out = a.try_run(&["vault", "ls"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("locked: run `deadbolt unlock`"));
    assert_eq!(a.try_run(&["ls"]).status.code(), Some(3));
    assert_eq!(a.state(), "locked");
    a.run(&["unlock"]);
    assert!(a.run(&["vault", "ls"]).contains("personal"));
    assert_eq!(a.state(), "unlocked");

    // Wrong passphrase.
    a.run(&["lock"]);
    let out = a.output(a.cmd(&["unlock"]).env("DEADBOLT_PASSPHRASE", "wrong"));
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("wrong passphrase"));
    assert_eq!(a.state(), "locked");

    // Idle timeout.
    a.run(&["unlock", "--timeout", "2s"]);
    assert_eq!(a.state(), "unlocked");
    assert!(a.run(&["debug", "daemon", "status"]).contains("locks in\t"));
    eventually("idle lock", || a.state() == "locked");

    // Config file default.
    std::fs::create_dir_all(a.path("config/deadbolt")).unwrap();
    std::fs::write(
        a.path("config/deadbolt/config.toml"),
        "unlock_timeout = \"1h\"\n",
    )
    .unwrap();
    a.run(&["unlock"]);
    let status = a.run(&["debug", "daemon", "status"]);
    assert_eq!(a.state(), "unlocked");
    assert!(
        status.contains("locks in\t59m") || status.contains("locks in\t1h"),
        "{status}"
    );
}

/// A bad first vault name is refused before the device is set up, so the
/// corrected `init` still sets it up, under the name given that time.
#[test]
fn a_bad_first_vault_name_leaves_the_device_unset() {
    let a = Device::new();
    let error = a.fail(&["init", "Bad Name", "--device-name", "first"]);
    assert!(error.contains("invalid vault name"), "{error}");
    assert_eq!(a.state(), "not set up");
    a.run(&["init", "good", "--device-name", "second"]);
    assert_eq!(a.devices(), ["second"]);
}

/// `init --json` prints the vault and its kit as one object and nothing else.
#[test]
fn init_json_prints_the_kit_as_one_object() {
    let a = Device::new();
    let out = a.run(&["init", "--device-name", "alpha", "--json"]);
    assert_eq!(out.lines().count(), 1, "{out}");
    let created: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(created["name"], "personal");
    assert_eq!(created["default"], true);
    assert!(!created["vault"].as_str().unwrap().is_empty(), "{out}");
    let words = created["recovery_kit"].as_str().unwrap();
    assert_eq!(words.split(' ').count(), 24, "{out}");
}

#[test]
fn pairing_membership_and_removal() {
    let a = Device::new();
    let b = Device::new();
    let c = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    a.run(&["init", "other"]);

    pair(&a, &b, "beta", Some("personal"));
    assert_eq!(a.devices(), ["alpha", "beta"]);
    assert_eq!(b.devices(), ["alpha", "beta"]);
    let ls = b.run(&["vault", "ls"]);
    assert!(
        ls.starts_with("personal\t") && ls.trim_end().ends_with("default"),
        "{ls}"
    );
    assert_eq!(ls.lines().count(), 1, "only the paired vault is shared");

    // b admits c; a learns about c through b.
    pair(&b, &c, "gamma", None);
    assert_eq!(c.devices(), ["alpha", "beta", "gamma"]);
    eventually("a to learn about gamma", || {
        a.run(&["sync"]);
        a.devices() == ["alpha", "beta", "gamma"]
    });
    // c learned a's address from b and can sync with it directly.
    let out = c.run(&["sync"]);
    assert!(out.lines().all(|line| line.contains("\tok ")), "{out}");

    // A rename propagates.
    a.run(&["vault", "rename", "personal", "family"]);
    a.run(&["sync"]);
    eventually("rename to reach c", || {
        c.run(&["sync"]);
        c.run(&["vault", "ls"]).starts_with("family\t")
    });

    // a removes c; b hears about it; c can no longer sync with anyone.
    assert_eq!(
        a.run(&["devices", "remove", "gamma"]),
        "removed gamma from family\n"
    );
    assert_eq!(a.devices(), ["alpha", "beta"]);
    eventually("b to learn about the removal", || {
        a.run(&["sync"]);
        b.devices() == ["alpha", "beta"]
    });
    let out = c.try_run(&["sync"]);
    assert!(!out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 2, "{stdout}");
    assert!(
        stdout
            .lines()
            .all(|line| line.contains("error: ") && line.contains("rejected")),
        "{stdout}"
    );
    // b still syncs with a.
    let out = b.run(&["sync"]);
    assert!(out.starts_with("alpha\t") && out.contains("\tok "), "{out}");

    // Re-pairing gamma into family (from which it was removed) is refused, and
    // that spends the code; a's next code into its other vault works.
    let (child, _rx, code) = start_add(&a, Some("family"));
    let err = c.fail(&["join", &code, "--device-name", "gamma"]);
    assert!(err.contains("can't rejoin"), "{err}");
    let (status, err) = finish_add(child);
    assert!(!status.success());
    assert!(
        err.contains("that device was removed from family and can't rejoin it"),
        "{err}"
    );
    let (child, rx, code) = start_add(&a, Some("other"));
    let out = c.run(&["join", &code, "--device-name", "gamma"]);
    assert_eq!(out, "✓ joined \"other\" from alpha\n");
    assert!(finish_add(child).0.success());
    let joined = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(joined, "✓ gamma joined other");
    let out = c.run(&["sync", "--vault", "other"]);
    assert!(out.starts_with("alpha\t") && out.contains("\tok "), "{out}");

    // Restarting the daemon keeps everything (store + meta).
    a.run(&["debug", "daemon", "stop"]);
    a.run(&["unlock"]);
    assert_eq!(a.devices(), ["alpha", "beta"]);
    assert!(a.run(&["vault", "ls"]).contains("other\t"));
}

/// A device leaves: its removal reaches the vault's other member, which
/// drops it, and the vault's files are gone here. Away from everyone it
/// can only delete here with --force; alone in a vault it deletes with --yes.
#[test]
fn leaving_and_deleting_a_vault() {
    let a = Device::new();
    let b = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    pair(&a, &b, "beta", None);
    let id = b.run(&["vault", "ls"]);
    assert!(id.starts_with("personal	"), "{id}");
    let vaults = b.path("home").join("v");
    let held = || {
        std::fs::read_dir(&vaults)
            .map(|d| d.flatten().count())
            .unwrap_or(0)
    };
    assert_eq!(held(), 1);
    assert_eq!(
        b.run(&["vault", "leave"]),
        "left personal
"
    );
    assert_eq!(a.devices(), ["alpha"], "a dropped b");
    assert!(b.run(&["vault", "ls"]).trim().is_empty());
    assert_eq!(held(), 0, "nothing of the vault is left on b");
    // a still writes, under a key b never had.
    a.run(&[
        "new",
        "login",
        "username=sam",
        "url=github.com",
        "password=hunter22",
    ]);

    // Alone in it now: a deletes it only once told to.
    let err = a.fail(&["vault", "leave"]);
    assert!(err.contains("--yes"), "{err}");
    assert_eq!(
        a.run(&["vault", "leave", "--yes"]),
        "deleted personal
"
    );
    assert!(a.run(&["vault", "ls"]).trim().is_empty());

    // Nobody to hand the removal to: refused, then deleted with --force.
    let c = Device::new();
    let d = Device::new();
    c.run(&["init", "--device-name", "gamma"]);
    pair(&c, &d, "delta", None);
    c.run(&["debug", "daemon", "stop"]);
    let mut leave = d.cmd(&["vault", "leave"]);
    leave.env("DEADBOLT_TEST_LEAVE_SECS", "1");
    let out = d.output(&mut leave);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--force"), "{err}");
    assert!(
        d.run(&["vault", "ls"]).starts_with("personal	"),
        "still held"
    );
    assert_eq!(
        d.run(&["vault", "leave", "--force"]),
        "deleted personal here; remove this device from another one
"
    );
    assert!(d.run(&["vault", "ls"]).trim().is_empty());
}

#[test]
fn second_device_cannot_join_twice_or_pair_unknown_vault() {
    let a = Device::new();
    let b = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    a.run(&["init", "work"]);
    pair(&a, &b, "beta", Some("work"));
    assert_eq!(b.run(&["vault", "ls"]).split('\t').next(), Some("work"));
    // Joining another vault on an existing device.
    pair(&a, &b, "beta", Some("personal"));
    assert_eq!(b.run(&["vault", "ls"]).lines().count(), 2);
    let err = a.fail(&["devices", "add", "--vault", "nope"]);
    assert!(err.contains("no vault named nope"), "{err}");
    let err = b.fail(&["join", "DBPAIRAAAA"]);
    assert!(err.contains("invalid pairing code"), "{err}");
    let err = b.fail(&["join", "violin", "garden", "tiger", "lamp", "zoo"]);
    assert!(err.contains("update both devices"), "{err}");
    // Several vaults and no terminal to choose on: name one.
    let err = a.fail(&["devices", "add"]);
    assert!(err.contains("several vaults (personal, work)"), "{err}");
}

/// A code works once: someone else using it is loud on the device that comes
/// second. A mistyped code finds no device.
#[test]
fn codes_are_single_use_and_a_wrong_one_finds_nothing() {
    let a = Device::new();
    let b = Device::new();
    let c = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    b.run(&["init", "--device-name", "beta"]);
    c.run(&["init", "--device-name", "gamma"]);
    let (child, _rx, code) = start_add(&a, None);

    let mut wrong = c.cmd(&["join", "violin-garden-tiger-lamp"]);
    wrong.env("DEADBOLT_TEST_PAIR_FIND_SECS", "1");
    let out = c.output(&mut wrong);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no device is showing that code"), "{err}");

    // c gets there first; b, the legitimate device, hears it was used.
    assert_eq!(
        c.run(&["join", &code]),
        "✓ joined \"personal\" from alpha\n"
    );
    assert!(finish_add(child).0.success());
    let err = b.fail(&["join", &code]);
    assert!(err.contains("that code was already used"), "{err}");
    assert!(err.contains("someone else may have used it"), "{err}");
    assert_eq!(a.devices(), ["alpha", "gamma"]);
}

/// The daemon's side of `join` on a device that isn't set up, as a client
/// without a passphrase up front sees it: `joined` asking for
/// the passphrase, and nothing on disk before the answer. Hanging up instead
/// discards the join; the inviter then lists a device never seen, which
/// `devices remove` takes out.
#[test]
fn a_new_device_asks_for_its_passphrase_last() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    for answer in [false, true] {
        let b = Device::new();
        b.run(&["debug", "whoami"]);
        let paths = deadbolt_client::Paths::from_vars(|name| match name {
            "DEADBOLT_HOME" => Some(b.path("home").into()),
            "XDG_RUNTIME_DIR" => Some(b.path("run").into()),
            "XDG_STATE_HOME" => Some(b.path("state").into()),
            "XDG_CONFIG_HOME" => Some(b.path("config").into()),
            _ => None,
        });
        // Talk to the socket through a bridge. Closing its stdin hangs up.
        let mut bridge = b
            .cmd_of(
                "python3".as_ref(),
                &["-c", SOCKET_BRIDGE, paths.socket.to_str().unwrap()],
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut socket = bridge.stdin.take().unwrap();
        let (add, _added, code) = start_add(&a, None);
        let request = serde_json::json!({
            "v": deadbolt_proto::daemon::PROTOCOL_VERSION,
            "cmd": "join",
            "code": code,
            "device_name": "beta",
            "passphrase": null,
        });
        socket.write_all(format!("{request}\n").as_bytes()).unwrap();
        let mut lines = BufReader::new(bridge.stdout.take().unwrap()).lines();
        let mut next = || -> serde_json::Value {
            serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap()
        };
        let joined = next();
        assert_eq!(joined["event"]["event"], "joined", "{joined}");
        assert_eq!(joined["event"]["vault"], "personal");
        assert_eq!(joined["event"]["inviter"]["name"], "alpha");
        assert_eq!(joined["event"]["passphrase"], true);
        assert!(finish_add(add).0.success());
        assert_eq!(b.state(), "not set up");
        assert!(!b.path("home").join("device").exists());
        if answer {
            socket
                .write_all(b"{\"answer\":true,\"passphrase\":\"chosen late\"}\n")
                .unwrap();
            let reply = next();
            assert_eq!(reply["type"], "ok", "{reply}");
            assert_eq!(reply["reply"]["vault"]["name"], "personal");
            drop(socket);
            wait(&mut bridge, Duration::from_secs(30));
            assert_eq!(b.devices(), ["alpha", "beta"]);
            b.run(&["lock"]);
            let out = b.try_run_stdin(&["unlock", "--passphrase-stdin"], "chosen late\n");
            assert!(out.status.success());
            eventually("a to see beta", || {
                a.run(&["sync"]);
                a.run(&["devices"]).contains("beta\t")
                    && !a.run(&["devices"]).contains("never seen")
            });
        } else {
            drop(lines);
            drop(socket);
            // It may die writing to the reader dropped above: only gone.
            wait(&mut bridge, Duration::from_secs(30));
            std::thread::sleep(Duration::from_millis(500));
            assert_eq!(b.state(), "not set up");
            assert!(!b.path("home").join("device").exists());
            let devices = a.run(&["devices"]);
            assert!(
                devices.contains("beta\t") && devices.contains("never seen"),
                "{devices}"
            );
            a.run(&["devices", "remove", "beta"]);
            assert_eq!(a.devices(), ["alpha"]);
        }
    }
}

/// Without a passphrase from the env, stdin or a terminal, a new device's
/// join fails before showing a code; with one on stdin it joins.
#[test]
fn a_new_device_join_needs_a_passphrase_source() {
    let a = Device::new();
    let b = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let mut cmd = b.cmd(&["join", "violin-garden-tiger-lamp"]);
    cmd.env_remove("DEADBOLT_PASSPHRASE");
    let out = b.output(&mut cmd);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--passphrase-stdin"));

    let (add, _added, code) = start_add(&a, None);
    let mut cmd = b.cmd(&["join", &code, "--passphrase-stdin", "--device-name", "beta"]);
    cmd.env_remove("DEADBOLT_PASSPHRASE");
    let out = b.with_stdin(cmd, "from stdin\n");
    assert!(out.status.success(), "{out:?}");
    assert!(finish_add(add).0.success());
    b.run(&["lock"]);
    let out = b.try_run_stdin(&["unlock", "--passphrase-stdin"], "from stdin\n");
    assert!(out.status.success());
}

/// `deadbolt app` with a stand-in for the app it starts (the `deadbolt-ui`
/// beside it) that records each start and the token it was given. The app's
/// window is a watcher with `app` set. The first opening adds the desktop
/// entry. `deadbolt ui` runs it in the foreground, arguments and exit status
/// passed through.
#[cfg(target_os = "linux")]
#[test]
fn app_comes_forward_through_the_daemon_instead_of_starting_again() {
    use deadbolt_proto::daemon::Change;
    use std::os::unix::fs::PermissionsExt;

    let a = Device::new();
    let bin = a.path("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let deadbolt = bin.join("deadbolt");
    if std::fs::hard_link(BIN, &deadbolt).is_err() {
        std::fs::copy(BIN, &deadbolt).unwrap();
    }
    let starts = a.path("starts");
    let ui = bin.join("deadbolt-ui");
    std::fs::write(
        &ui,
        format!(
            "#!/bin/sh\necho \"${{*:-app}} ${{XDG_ACTIVATION_TOKEN:-none}}\" >> '{}'\nexit 7\n",
            starts.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&ui, std::fs::Permissions::from_mode(0o755)).unwrap();
    let entry = a.path("data/applications/anomaly.deadbolt.desktop");

    // No display: nothing starts, and it says why.
    let mut cmd = a.cmd_of(&deadbolt, &["app"]);
    cmd.env_remove("WAYLAND_DISPLAY").env_remove("DISPLAY");
    let out = a.output(&mut cmd);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no graphical session"));
    assert!(!entry.exists());

    let app = |vars: &[(&str, &str)]| {
        let mut cmd = a.cmd_of(&deadbolt, &["app"]);
        cmd.env_remove("XDG_ACTIVATION_TOKEN")
            .env_remove("DESKTOP_STARTUP_ID")
            .env_remove("DISPLAY")
            .env("WAYLAND_DISPLAY", "wayland-test")
            .envs(vars.iter().copied());
        assert!(a.output(&mut cmd).status.success());
    };
    let started = || {
        std::fs::read_to_string(&starts)
            .unwrap_or_default()
            .lines()
            .map(String::from)
            .collect::<Vec<_>>()
    };

    // No daemon: the app starts, and takes the launcher's token itself.
    app(&[("XDG_ACTIVATION_TOKEN", "one")]);
    eventually("the first start", || started() == ["app one"]);
    assert_eq!(a.daemon_pid(), None, "opening the app starts no daemon");
    let written = std::fs::read_to_string(&entry).unwrap();
    assert!(
        written.contains(&format!("Exec={} app\n", deadbolt.display())),
        "{written}"
    );
    // An entry already there stays as it is.
    std::fs::write(&entry, "[Desktop Entry]\nExec=/elsewhere app\n").unwrap();

    // A daemon, but no app watching: it starts.
    a.run(&["debug", "whoami"]);
    app(&[("XDG_ACTIVATION_TOKEN", "two")]);
    eventually("the second start", || started() == ["app one", "app two"]);
    assert_eq!(
        std::fs::read_to_string(&entry).unwrap(),
        "[Desktop Entry]\nExec=/elsewhere app\n"
    );

    // The app's window watches: later launches bring it forward with their token.
    let paths = deadbolt_client::Paths::from_vars(|name| match name {
        "DEADBOLT_HOME" => Some(a.path("home").into()),
        "XDG_RUNTIME_DIR" => Some(a.path("run").into()),
        "XDG_STATE_HOME" => Some(a.path("state").into()),
        "XDG_CONFIG_HOME" => Some(a.path("config").into()),
        _ => None,
    });
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let next = |watch: &mut deadbolt_client::Watch| {
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), watch.next())
                .await
                .expect("a change in time")
                .unwrap()
        })
    };
    let mut watch = runtime
        .block_on(deadbolt_client::watch(&paths, true))
        .unwrap();
    assert_eq!(next(&mut watch), Some(Change::Watching));
    app(&[("XDG_ACTIVATION_TOKEN", "three")]);
    assert_eq!(
        next(&mut watch),
        Some(Change::Activate {
            token: Some("three".into())
        })
    );
    app(&[("DESKTOP_STARTUP_ID", "x11-startup_TIME42")]);
    assert_eq!(
        next(&mut watch),
        Some(Change::Activate {
            token: Some("x11-startup_TIME42".into())
        })
    );
    app(&[]);
    assert_eq!(next(&mut watch), Some(Change::Activate { token: None }));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(started(), ["app one", "app two"], "nothing started again");

    // `deadbolt ui` is the app in the foreground, whatever is running.
    let mut ui = a.cmd_of(&deadbolt, &["ui", "--scene", "vault"]);
    let out = a.output(ui.env_remove("XDG_ACTIVATION_TOKEN"));
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(
        started().last().map(String::as_str),
        Some("--scene vault none")
    );
}

/// The daemon's log is a file only this user can read, inside a directory
/// only this user can look into, and it says where the daemon's paths are.
#[test]
fn the_daemon_log_is_private_and_names_its_paths() {
    let a = Device::new();
    a.run(&["init"]);
    let log = a.log_path().expect("the daemon wrote a log");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&log).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{log:?}");
        let dir = std::fs::metadata(log.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir, 0o700, "the state directory is private");
    }
    #[cfg(windows)]
    {
        assert!(deadbolt_os::fs::has_protected_private_dacl(&log).unwrap());
        assert!(deadbolt_os::fs::has_protected_private_dacl(log.parent().unwrap()).unwrap());
    }
    let text = a.log();
    assert!(text.contains("daemon started"), "{text}");
    assert!(text.contains("filter="), "{text}");
    assert!(text.contains("telemetry=false"), "{text}");
    assert!(text.contains("socket="), "{text}");
}

/// `debug daemon status` shows every field an operator needs, `--json` too,
/// and `debug logs` prints the log's header and its end without a secret.
#[test]
fn debug_status_logs_and_telemetry_describe_the_daemon() {
    let a = Device::new();
    a.run(&["init"]);
    let out = a.run(&["debug", "daemon", "status"]);
    for line in [
        "  socket\t",
        "  log\t",
        "  telemetry\toff",
        "  vaults\t",
        "  peers\t",
        "  touch id\t",
        "  caller\t",
    ] {
        assert!(out.contains(line), "{line:?} is missing from {out}");
    }

    let json: serde_json::Value =
        serde_json::from_str(&a.run(&["debug", "daemon", "status", "--json"])).unwrap();
    assert_eq!(json["running"], true);
    assert_eq!(json["unlocked"], true);
    assert_eq!(json["protocol"], deadbolt_proto::daemon::PROTOCOL_VERSION);
    let log = json["log"].as_str().unwrap();
    assert!(log.ends_with("daemon.log"), "{log}");
    let size = std::fs::metadata(a.log_path().unwrap()).unwrap().len();
    assert_eq!(json["log_bytes"].as_u64().unwrap(), size);
    assert!(json.get("socket").is_some());

    let header = a.run(&["debug", "logs", "--lines", "5"]);
    let mut lines = header.lines();
    let first = lines.next().unwrap();
    assert!(
        first.ends_with(')') && first.contains("daemon.log"),
        "{first}"
    );
    assert!(lines.count() <= 5, "{header}");

    let tail = a.run(&["debug", "logs", "--lines", "200"]);
    assert!(tail.contains("daemon started"), "{tail}");
    assert!(
        !tail.contains(&format!("passphrase: {PASSPHRASE}")),
        "{tail}"
    );

    let status = a.run(&["debug", "telemetry", "status"]);
    assert!(status.starts_with("setting\tnothing (off)"), "{status}");
    assert!(status.contains("endpoint\toff"), "{status}");

    let on = a.run(&["debug", "telemetry", "on"]);
    assert!(on.starts_with("telemetry on\t127.0.0.1:27686"), "{on}");
    let status = a.run(&["debug", "telemetry", "status"]);
    assert!(status.starts_with("setting\tconfig.toml"), "{status}");
    assert!(status.contains("endpoint\t127.0.0.1:27686"), "{status}");
    let off = a.run(&["debug", "telemetry", "off"]);
    assert_eq!(off.lines().next().unwrap(), "telemetry off");
    let status = a.run(&["debug", "telemetry", "status"]);
    assert!(status.starts_with("setting\tnothing (off)"), "{status}");
}

#[test]
fn daemon_is_single_instance() {
    let a = Device::new();
    a.run(&["init"]);
    let pid = a.daemon_pid().expect("daemon running");
    let out = a.try_run(&["daemon"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already running"));
    assert_eq!(a.daemon_pid(), Some(pid));
    assert_eq!(a.run(&["debug", "daemon", "stop"]), "stopped\n");
    assert_eq!(a.daemon_pid(), None);
    assert_eq!(a.run(&["debug", "daemon", "stop"]), "not running\n");
}

/// An older build's `deadbolt update` restarts the daemon as `deadbolt
/// agent` and waits for it at `agent.sock`.
#[test]
fn the_daemon_answers_under_its_old_name() {
    let a = Device::new();
    a.run(&["init"]);
    a.run(&["debug", "daemon", "stop"]);
    let paths = deadbolt_client::Paths::from_vars(|name| match name {
        "DEADBOLT_HOME" => Some(a.path("home").into()),
        "XDG_RUNTIME_DIR" => Some(a.path("run").into()),
        "XDG_STATE_HOME" => Some(a.path("state").into()),
        "XDG_CONFIG_HOME" => Some(a.path("config").into()),
        _ => None,
    });
    let old = paths.socket.with_file_name("agent.sock");
    let mut daemon = a
        .cmd(&["agent"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    #[cfg(unix)]
    eventually("the old socket to answer", || {
        std::os::unix::net::UnixStream::connect(&old).is_ok()
    });
    assert!(a.daemon_pid().is_some());
    assert_eq!(a.run(&["debug", "daemon", "stop"]), "stopped\n");
    assert!(wait(&mut daemon, Duration::from_secs(30)).success());
    assert!(std::fs::symlink_metadata(&old).is_err());
}

#[test]
fn whoami_and_activity_name_the_caller_never_values() {
    let a = Device::new();
    a.run(&["init"]);
    let me: serde_json::Value =
        serde_json::from_str(&a.run(&["debug", "whoami", "--json"])).unwrap();
    assert_eq!(me["class"], "caller");
    assert_ne!(me["pid"], 0);

    a.run(&[
        "new",
        "login",
        "--name",
        "GitHub",
        "password=hunter2-hunter2",
    ]);
    a.run(&["get", "GitHub"]);
    let activity = a.run(&["activity", "--since", "1h", "--json"]);
    assert!(!activity.contains("hunter2"), "{activity}");
    let entries: Vec<serde_json::Value> = activity
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let get = &entries[0];
    assert_eq!(get["command"], "item-get");
    assert_eq!(get["items"][0]["title"], "GitHub");
    assert_eq!(get["fields"], serde_json::json!(["password"]));
    assert_eq!(get["caller"]["label"], me["label"]);
    assert!(entries.iter().any(|e| e["command"] == "item-new"));
    assert!(
        a.run(&["activity"])
            .contains("\titem-get\tGitHub\tpassword")
    );
}

/// Runs deadbolt with `input` on stdin.
fn piped(device: &Device, args: &[&str], input: &str) -> (bool, String, String) {
    let (code, out, err) = piped_code(device, args, input);
    (code == 0, out, err)
}

/// [`piped`], with the exit code.
fn piped_code(device: &Device, args: &[&str], input: &str) -> (i32, String, String) {
    let output = device.try_run_stdin(args, input);
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

const CONCEALED: &str = "<concealed by deadbolt>";
const TOKEN: &str = "ghp-secret-token-123";

fn activity(device: &Device) -> Vec<serde_json::Value> {
    device
        .run(&["activity", "--json"])
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn run_inject_and_read_resolve_references() {
    let a = Device::new();
    a.run(&["init"]);
    let github = new(
        &a,
        &[
            "login",
            "--name",
            "GitHub",
            &format!("token={TOKEN}"),
            "password=hunter2-hunter2",
        ],
    );
    new(&a, &["login", "--name", "Dup", "password=one-one-one"]);
    new(&a, &["login", "--name", "Dup", "password=two-two-two"]);
    let seen = a.path("seen");

    // The command gets the value, its stdin and its exit code come through,
    // and its output shows the value concealed, even split across writes
    // (two writes, back to back: well inside the 100 ms after which held
    // output goes out, however slow the machine).
    let script = format!(
        r#"printf %s "$TOKEN" >'{}'; echo "t=$TOKEN"; printf %s "$TOKEN" >&2; printf ghp-secret; printf '%s\n' -token-123; cat; exit 7"#,
        seen.display()
    );
    let (code, out, err) = piped_code(
        &a,
        &[
            "run",
            "--env",
            "TOKEN=deadbolt://personal/GitHub/token",
            "--",
            "sh",
            "-c",
            &script,
        ],
        "from stdin",
    );
    assert_eq!(code, 7, "{err}");
    assert_eq!(std::fs::read_to_string(&seen).unwrap(), TOKEN);
    assert_eq!(out, format!("t={CONCEALED}\n{CONCEALED}\nfrom stdin"));
    assert_eq!(err, CONCEALED);

    // By short id, from an env file, unmasked on request; plain values pass.
    let env_file = a.path("env.tpl");
    std::fs::write(
        &env_file,
        format!("# for tests\nexport PW=\"deadbolt://{github}/password\"\nPLAIN=just text\n"),
    )
    .unwrap();
    let (code, out, _) = piped_code(
        &a,
        &[
            "run",
            "--env-file",
            env_file.to_str().unwrap(),
            "--no-mask",
            "--",
            "sh",
            "-c",
            r#"echo "$PW $PLAIN""#,
        ],
        "",
    );
    assert_eq!((code, out.as_str()), (0, "hunter2-hunter2 just text\n"));

    // A title two items share is an error naming both; nothing runs.
    let (code, _, err) = piped_code(
        &a,
        &[
            "run",
            "--env",
            "X=deadbolt://Dup/password",
            "--",
            "sh",
            "-c",
            "echo ran",
        ],
        "",
    );
    assert_ne!(code, 0);
    assert!(
        err.contains("names 2 items") && !err.contains("one-one-one"),
        "{err}"
    );
    // A value that isn't a reference is never echoed.
    let (code, _, err) = piped_code(&a, &["run", "--env", "X=hunter2-pasted", "--", "true"], "");
    assert_ne!(code, 0);
    assert!(
        err.contains("--env X: the value isn't a deadbolt:// reference")
            && !err.contains("hunter2"),
        "{err}"
    );
    let (code, _, err) = piped_code(
        &a,
        &["run", "--env", "X=deadbolt://GitHub", "--", "true"],
        "",
    );
    assert_ne!(code, 0);
    assert!(err.contains("deadbolt://[vault/]item/field"), "{err}");

    // inject writes 0600, and replaces only its own, unchanged output.
    let template = a.path("config.tpl");
    std::fs::write(
        &template,
        "token: {{ deadbolt://GitHub/token }}\nkeep: {{ other }}\n",
    )
    .unwrap();
    let out_file = a.path("config.yml");
    let inject = |extra: &[&str]| {
        let mut args = vec![
            "inject",
            "-i",
            template.to_str().unwrap(),
            "-o",
            out_file.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        piped_code(&a, &args, "")
    };
    std::fs::write(&out_file, "mine").unwrap();
    let (code, _, err) = inject(&[]);
    assert_ne!(code, 0);
    assert!(err.contains("--force"), "{err}");
    assert_eq!(std::fs::read_to_string(&out_file).unwrap(), "mine");
    assert_eq!(inject(&["--force"]).0, 0);
    let expected = format!("token: {TOKEN}\nkeep: {{{{ other }}}}\n");
    assert_eq!(std::fs::read_to_string(&out_file).unwrap(), expected);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out_file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    #[cfg(windows)]
    assert!(deadbolt_os::fs::has_protected_private_dacl(&out_file).unwrap());
    assert_eq!(inject(&[]).0, 0, "its own output is replaced");
    std::fs::write(&out_file, "edited").unwrap();
    assert_ne!(inject(&[]).0, 0, "an edited output is not");

    // read prints one value.
    let (code, out, _) = piped_code(&a, &["read", "deadbolt://personal/GitHub/token"], "");
    assert_eq!((code, out), (0, format!("{TOKEN}\n")));

    // Each resolve is an entry naming the item, field and purpose, never a
    // value.
    let raw = a.run(&["activity", "--json"]);
    assert!(
        !raw.contains(TOKEN) && !raw.contains("hunter2-hunter2"),
        "{raw}"
    );
    let entries = activity(&a);
    for (command, tier) in [
        ("resolve-run", "use"),
        ("resolve-inject", "use"),
        ("resolve-read", "read"),
    ] {
        let entry = entries
            .iter()
            .find(|e| {
                e["command"] == command
                    && e["outcome"] == "allowed"
                    && e["fields"] == serde_json::json!(["token"])
            })
            .unwrap_or_else(|| panic!("no {command} in {raw}"));
        assert_eq!(entry["tier"], tier);
        assert_eq!(entry["items"][0]["title"], "GitHub");
        assert!(
            entry["items"][0]["id"]
                .as_str()
                .unwrap()
                .starts_with(&github)
        );
    }
}

#[test]
fn shares_a_daemon_of_another_build() {
    let a = Device::new();
    let old = a.output(
        a.cmd(&["debug", "whoami"])
            .env("DEADBOLT_TEST_VERSION", "0.0.0-old"),
    );
    assert!(old.status.success());
    let pid = a.daemon_pid().unwrap();
    // Two builds of one protocol, in turns: neither replaces the other's daemon.
    for _ in 0..2 {
        a.run(&["debug", "whoami"]);
        assert_eq!(a.state(), "not set up");
        let out = a.output(
            a.cmd(&["debug", "whoami"])
                .env("DEADBOLT_TEST_VERSION", "0.0.0-other"),
        );
        assert!(out.status.success());
    }
    assert_eq!(a.daemon_pid().unwrap(), pid);
    let out = a.run(&["debug", "daemon", "status"]);
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines[0].ends_with("version 0.0.0-old"), "{out}");
    assert_eq!(lines[1], "not set up", "{out}");
}

#[test]
fn replaces_a_daemon_of_an_older_protocol() {
    let a = Device::new();
    // A daemon this copy can't use is named as soon as it answers, the one
    // it just started too, and left running.
    let old = a.output(
        a.cmd(&["debug", "whoami"])
            .env("DEADBOLT_TEST_PROTOCOL", "1"),
    );
    assert!(!old.status.success());
    let error = String::from_utf8_lossy(&old.stderr);
    assert!(
        error.contains("a Deadbolt daemon of another build is running"),
        "{error}"
    );
    let old_pid = a.daemon_pid().unwrap();

    a.run(&["debug", "whoami"]);
    assert_eq!(a.state(), "not set up");
    let pid = a.daemon_pid().unwrap();
    assert_ne!(pid, old_pid);
    a.run(&["debug", "whoami"]);
    assert_eq!(a.daemon_pid().unwrap(), pid);
}

#[test]
fn leaves_a_daemon_of_a_newer_protocol_running() {
    let a = Device::new();
    // Named by the copy that started it too, as soon as it answers: it used
    // to be taken for a daemon this copy speaks to.
    let newer = a.output(a.cmd(&["debug", "whoami"]).env(
        "DEADBOLT_TEST_PROTOCOL",
        (deadbolt_proto::daemon::PROTOCOL_VERSION + 1).to_string(),
    ));
    assert!(!newer.status.success());
    let error = String::from_utf8_lossy(&newer.stderr);
    assert!(
        error.contains("a newer Deadbolt daemon is running"),
        "{error}"
    );
    let pid = a.daemon_pid().unwrap();

    let error = a.fail(&["debug", "whoami"]);
    for part in [
        "a newer Deadbolt daemon is running",
        BIN,
        &format!("pid {pid}"),
        "Update this copy of Deadbolt",
        "reopen Deadbolt.app",
    ] {
        assert!(error.contains(part), "{error}");
    }
    assert!(!error.contains("debug daemon stop"), "{error}");
    assert_eq!(a.daemon_pid().unwrap(), pid);
    // Still stoppable by hand, though the error no longer names stopping it:
    // that advice would lock the vaults of the newer daemon's clients.
    assert_eq!(a.run(&["debug", "daemon", "stop"]), "stopped\n");
    a.run(&["debug", "whoami"]);
    assert_ne!(a.daemon_pid().unwrap(), pid);
}

#[test]
fn passphrase_from_stdin_or_env_only() {
    let a = Device::new();
    let init = |args: &[&str], input: &str| {
        let mut cmd = a.cmd(args);
        cmd.env_remove("DEADBOLT_PASSPHRASE");
        a.with_stdin(cmd, input)
    };
    // No terminal, no env, no flag: an error, never a prompt.
    let out = init(&["init", "--device-name", "alpha"], "");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("DEADBOLT_PASSPHRASE"));

    let out = init(
        &["init", "--device-name", "alpha", "--passphrase-stdin"],
        "from stdin\n",
    );
    assert!(out.status.success());
    a.run(&["lock"]);
    // The env passphrase is not this one.
    assert!(!a.try_run(&["unlock"]).status.success());
    let out = init(&["unlock", "--passphrase-stdin"], "wrong\n");
    assert!(String::from_utf8_lossy(&out.stderr).contains("wrong passphrase"));
    let out = init(&["unlock", "--passphrase-stdin"], "from stdin\n");
    assert!(out.status.success(), "unlock failed");
    assert_eq!(a.state(), "unlocked");
}

/// The short id `new` prints.
fn new(device: &Device, args: &[&str]) -> String {
    let out = device.run(&[&["new"], args].concat());
    let short = out.trim().to_string();
    assert!(
        short.len() >= 4 && short.bytes().all(|b| b.is_ascii_hexdigit()),
        "{out}"
    );
    short
}

#[test]
fn items() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);

    let github = new(
        &a,
        &[
            "login",
            "username=sam",
            "url=github.com",
            "password=hunter2",
        ],
    );
    let work = new(
        &a,
        &[
            "login",
            "username=sam@work.example",
            "url=https://www.google.com/",
        ],
    );
    new(
        &a,
        &["login", "username=sam.personal@gmail.com", "url=google.com"],
    );

    // Defaults and -f.
    assert_eq!(a.run(&["get", "github"]), "hunter2\n");
    assert_eq!(
        a.run(&["get", "GitHub", "-f", "url"]),
        "https://github.com\n"
    );
    assert_eq!(a.run(&["get", &github, "-f", "username"]), "sam\n");

    // Two Google logins: ambiguous until a username word tells them apart.
    let err = a.fail(&["get", "google"]);
    assert!(err.contains("matches 2 items"), "{err}");
    assert!(err.contains("\tgoogle.com\tsam@work.example"), "{err}");
    assert!(
        err.contains("\tgoogle.com\tsam.personal@gmail.com"),
        "{err}"
    );
    let generated = a.run(&["get", "google", "work"]);
    let generated = generated.trim_end_matches('\n');
    assert_eq!(generated.len(), 24, "{generated}");
    assert!(generated.bytes().all(|b| b.is_ascii_graphic()));
    assert!(generated.bytes().any(|b| !b.is_ascii_alphanumeric()));
    assert_eq!(a.run(&["get", "GOOGLE", "Personal"]).len(), 25);
    // Id prefixes match too.
    assert_eq!(
        a.run(&["get", &work, "-f", "username"]),
        "sam@work.example\n"
    );
    assert!(
        a.fail(&["get", "nothing-like-this"])
            .contains("no item matches")
    );

    // Generated password options.
    new(
        &a,
        &[
            "login",
            "url=short.example",
            "--length",
            "12",
            "--no-symbols",
        ],
    );
    let short = a.run(&["get", "short.example"]);
    assert_eq!(short.trim_end().len(), 12);
    assert!(short.trim_end().bytes().all(|b| b.is_ascii_alphanumeric()));

    // field=- reads stdin (raw, one trailing newline stripped).
    let out = a.try_run_stdin(
        &["new", "login", "url=stdin.example", "password=-"],
        "from stdin\n",
    );
    assert!(out.status.success());
    assert_eq!(a.run(&["get", "stdin"]), "from stdin\n");
    let out = a.try_run_stdin(&["new", "login", "password=-", "notes=-"], "x");
    assert!(String::from_utf8_lossy(&out.stderr).contains("only one field"));

    // Cards: number and expiry normalized; label from brand field or "card".
    new(
        &a,
        &[
            "card",
            "number=4242 4242-4242 4242",
            "expiry=04/27",
            "cvv=123",
            "cardholder=Sam Rivera",
        ],
    );
    new(
        &a,
        &[
            "card",
            "number=5555555555554444",
            "brand=Mastercard",
            "--name",
            "Travel",
        ],
    );
    new(&a, &["card", "number=6011000990139424", "brand=Discover"]);
    assert_eq!(a.run(&["get", "4242"]), "4242424242424242\n");
    assert_eq!(a.run(&["get", "4242", "-f", "expiry"]), "2027-04\n");
    let cards = a.run(&["ls", "--type", "card"]);
    let labels: Vec<&str> = cards
        .lines()
        .map(|l| l.split('\t').nth(1).unwrap())
        .collect();
    assert_eq!(
        labels,
        ["card •••• 4242", "Discover •••• 9424", "Travel"],
        "{cards}"
    );
    assert!(cards.contains("\tcard •••• 4242\t04/27\n"), "{cards}");
    assert_eq!(a.run(&["get", "mastercard", "-f", "brand"]), "Mastercard\n");

    // Multi-word search: "sam" matches logins and the cardholder, "4242" the last four.
    assert_eq!(
        a.run(&["get", "sam", "4242", "-f", "cardholder"]),
        "Sam Rivera\n"
    );
    assert!(a.fail(&["get", "sam"]).contains("matches 4 items"));
    // Secret values are never searched.
    assert!(a.fail(&["get", "hunter2"]).contains("no item matches"));

    // show masks secrets unless --reveal.
    let show = a.run(&["show", "4242"]);
    assert!(
        show.starts_with("type        card\nlabel       card •••• 4242\nid  "),
        "{show}"
    );
    assert!(show.contains("\nnumber      •••• 4242\n"), "{show}");
    assert!(show.contains("\ncvv         ••••••••\n"), "{show}");
    assert!(show.contains("\nexpiry      2027-04\n"), "{show}");
    assert!(!show.contains("4242424242424242"));
    let show = a.run(&["show", "4242", "--reveal"]);
    assert!(show.contains("\nnumber      4242424242424242\n"), "{show}");
    assert!(show.contains("\ncvv         123\n"), "{show}");

    // Schema rejection.
    for (args, error) in [
        (
            &["new", "hovercraft", "password=x"][..],
            "unknown item type",
        ),
        (&["new", "note"], "needs a name or a field"),
        (&["new", "card", "cvv=123"], "missing required field number"),
        (
            &["new", "card", "number=12ab34567890"],
            "must be 12-19 digits",
        ),
        (
            &["new", "card", "number=4242424242424242", "cvv=12"],
            "must be 3-4 digits",
        ),
        (
            &["new", "card", "number=4242424242424242", "expiry=13/27"],
            "not a month",
        ),
        (
            &["new", "login", "password:text=x"],
            "must be of type secret",
        ),
        (&["new", "login", "x:blob=1"], "unknown field type"),
        (&["new", "login", "Bad=1"], "invalid field name"),
        (&["new", "login", "nope"], "expected field[:type]=value"),
    ] {
        let err = a.fail(args);
        assert!(err.contains(error), "{args:?}: {err}");
    }

    // set / unset / rm.
    assert_eq!(
        a.run(&["set", "github", "password=new2", "--name", "Code"])
            .trim(),
        github
    );
    assert_eq!(a.run(&["get", "code"]), "new2\n");
    assert!(a.run(&["ls", "code"]).contains("\tCode\tsam\n"));
    a.run(&["set", "code", "--name", ""]);
    assert!(a.run(&["ls", "github"]).contains("\tgithub.com\tsam\n"));
    a.run(&["set", "github", "pin:secret=1234", "url=gitlab.com"]);
    assert_eq!(a.run(&["get", "gitlab", "-f", "pin"]), "1234\n");
    assert!(
        a.run(&["show", "gitlab"])
            .contains("\npin       ••••••••\n")
    );
    assert!(a.fail(&["set", "password=x"]).contains("needs a query"));
    assert!(a.fail(&["set", "gitlab"]).contains("nothing to change"));
    a.run(&["unset", "gitlab", "-f", "username"]);
    assert!(
        a.fail(&["get", "gitlab", "-f", "username"])
            .contains("no field username")
    );
    assert!(
        a.fail(&["unset", "4242", "-f", "number"])
            .contains("required")
    );
    // A login needs no password.
    a.run(&["unset", "gitlab", "-f", "password"]);
    assert_eq!(a.run(&["rm", "gitlab"]).trim(), github);
    assert!(a.fail(&["get", "gitlab"]).contains("no item matches"));
    assert_eq!(a.run(&["ls", "--type", "login"]).lines().count(), 4);

    // A deleted item is listed with when, and comes back as it was.
    let deleted = a.run(&["ls", "--deleted"]);
    assert_eq!(deleted.lines().count(), 1, "{deleted}");
    let columns: Vec<&str> = deleted.trim_end().split('\t').collect();
    // Both are prefixes of the item's id, unique among different items.
    assert!(
        github.starts_with(columns[0]) || columns[0].starts_with(&*github),
        "{deleted}"
    );
    assert_eq!(columns.len(), 3, "{deleted}");
    assert_eq!(columns[1], "gitlab.com");
    assert!(columns[2].starts_with("deleted "), "{deleted}");
    assert!(deleted.trim_end().ends_with("s ago"), "{deleted}");
    assert_eq!(a.run(&["restore", "gitlab"]).trim(), github);
    assert_eq!(a.run(&["get", "gitlab", "-f", "pin"]), "1234\n");
    assert_eq!(a.run(&["ls", "--deleted"]), "");
    assert!(
        a.fail(&["restore", "gitlab"])
            .contains("no deleted item matches")
    );
    a.run(&["rm", "gitlab"]);

    // Everything survives a daemon restart.
    a.run(&["debug", "daemon", "stop"]);
    a.run(&["unlock"]);
    assert_eq!(a.run(&["ls"]).lines().count(), 7);
}

#[test]
fn one_time_codes() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "url=github.com",
            "password=pw",
            "otp=otpauth://totp/GitHub:sam?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
        ],
    );
    new(&a, &["login", "url=gitlab.com", "password=pw"]);

    let code = a.run(&["code", "github"]);
    let code = code.trim_end_matches('\n');
    assert!(
        code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()),
        "{code}"
    );
    // `show` prints the current code with its time left; the secret takes
    // `--reveal` or `get -f otp`.
    let show = a.run(&["show", "github"]);
    let line = show.lines().find(|l| l.starts_with("otp ")).unwrap();
    let (digits, left) = line["otp".len()..].trim().split_once(' ').unwrap();
    assert!(
        digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit()),
        "{line}"
    );
    assert!(left.starts_with('(') && left.ends_with("s left)"), "{line}");
    assert!(!show.contains("JBSWY3DPEHPK3PXP"));
    let secret = "otpauth://totp/GitHub:sam?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
    assert!(a.run(&["show", "--reveal", "github"]).contains(secret));
    assert_eq!(a.run(&["get", "-f", "otp", "github"]).trim_end(), secret);
    a.run(&["set", "github", "backup:otp=KRSXG5CTMVRXEZLU"]);
    assert_eq!(
        a.run(&["get", "-f", "backup", "github"]).trim_end(),
        "KRSXG5CTMVRXEZLU"
    );
    assert_eq!(a.run(&["get", "github"]).trim_end(), "pw");
    assert!(
        a.fail(&["code", "gitlab"])
            .contains("gitlab.com has no one-time password")
    );
    let err = a.fail(&["set", "gitlab", "otp=123456"]);
    assert!(
        err.contains("invalid value for otp: the secret is not base32"),
        "{err}"
    );
    a.run(&["set", "gitlab", "otp=jbsw y3dp ehpk 3pxp"]);
    assert_eq!(a.run(&["code", "gitlab"]).trim_end().len(), 6);
}

/// Asking for codes, as a client showing one does every period, doesn't
/// hold the vault open: the idle lock still comes.
#[test]
fn codes_do_not_hold_off_the_idle_lock() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "url=github.com",
            "password=pw",
            "otp=JBSWY3DPEHPK3PXP",
        ],
    );
    a.run(&["unlock", "--timeout", "2s"]);
    let start = Instant::now();
    while a.state() != "locked" {
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "still unlocked while codes are asked for"
        );
        a.try_run(&["code", "github"]);
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[test]
fn concurrent_item_edits_on_two_devices() {
    let a = Device::new();
    let b = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    pair(&a, &b, "beta", None);
    let id = new(&a, &["login", "url=example.com", "password=start"]);
    eventually("b to receive the item", || {
        b.run(&["sync"]);
        b.try_run(&["get", &id]).status.success()
    });

    // Different fields: both survive.
    a.run(&["set", "example", "username=from-a"]);
    b.run(&["set", "example", "notes=from-b"]);
    for device in [&a, &b] {
        eventually("both edits to arrive", || {
            device.run(&["sync"]);
            let show = device.run(&["show", "example"]);
            show.contains("from-a") && show.contains("from-b")
        });
    }

    // Same field: both devices settle on the same one.
    a.run(&["set", "example", "password=from-a"]);
    b.run(&["set", "example", "password=from-b"]);
    eventually("both devices to agree", || {
        a.run(&["sync"]);
        b.run(&["sync"]);
        let (pa, pb) = (a.run(&["get", "example"]), b.run(&["get", "example"]));
        pa == pb && (pa == "from-a\n" || pa == "from-b\n")
    });
}

/// A Bitwarden unencrypted JSON export (web vault: Tools > Export vault).
const BITWARDEN_EXPORT: &str = r#"{
  "encrypted": false,
  "folders": [{ "id": "4f5e2a3b-0c1d-4e2f-9a8b-7c6d5e4f3a2b", "name": "Work" }],
  "items": [
    {
      "passwordHistory": [{ "lastUsedDate": "2024-01-02T03:04:05.000Z", "password": "old-pw-111" }],
      "revisionDate": "2024-05-06T07:08:09.123Z",
      "creationDate": "2023-01-01T00:00:00.000Z",
      "deletedDate": null,
      "id": "0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e",
      "organizationId": null,
      "folderId": "4f5e2a3b-0c1d-4e2f-9a8b-7c6d5e4f3a2b",
      "type": 1,
      "reprompt": 0,
      "name": "GitHub",
      "notes": "notes-secret-222",
      "favorite": true,
      "fields": [{ "name": "Recovery Code", "value": "recovery-secret-333", "type": 1, "linkedId": null }],
      "login": {
        "fido2Credentials": [],
        "uris": [{ "match": null, "uri": "https://github.com/login" }, { "match": null, "uri": "gh.io" }],
        "username": "sam",
        "password": "github-secret-444",
        "totp": "JBSWY3DPEHPK3PXP"
      },
      "collectionIds": null
    },
    {
      "id": "3b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e",
      "organizationId": null,
      "folderId": null,
      "type": 3,
      "reprompt": 0,
      "name": null,
      "notes": null,
      "favorite": false,
      "card": {
        "cardholderName": "Sam Rivera",
        "brand": "Visa",
        "number": "4242 4242 4242 4242",
        "expMonth": "4",
        "expYear": "2027",
        "code": "555"
      },
      "collectionIds": null
    },
    { "id": "6b1c", "type": 2, "name": "Wifi", "notes": "wifi-secret-666", "favorite": false, "secureNote": { "type": 0 } },
    { "id": "7b1c", "type": 1, "name": "Nopass", "favorite": false, "login": { "username": "x", "password": null } }
  ]
}"#;

#[test]
fn import() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let file = a.path("export.json");
    std::fs::write(&file, BITWARDEN_EXPORT).unwrap();
    let secrets = [
        "old-pw-111",
        "notes-secret-222",
        "recovery-secret-333",
        "github-secret-444",
        "JBSWY3DPEHPK3PXP",
        "4242",
        "555",
        "wifi-secret-666",
    ];
    let no_secrets = |output: &Output| {
        for text in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(text);
            for secret in secrets {
                assert!(!text.contains(secret), "{secret} leaked: {text}");
            }
        }
    };

    let summary = "4 from Bitwarden (logins 2, cards 1, secure notes 1)\n\
        dropped: 1 item's password history\n";
    let output = a.try_run(&["import", "--dry-run", file.to_str().unwrap()]);
    assert!(output.status.success());
    no_secrets(&output);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("dry run: would import {summary}")
    );
    assert_eq!(a.run(&["ls"]), "");

    let output = a.try_run(&["import", file.to_str().unwrap()]);
    assert!(output.status.success());
    no_secrets(&output);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("imported {summary}")
    );

    let ls = a.run(&["ls"]);
    let lines: Vec<&str> = ls.lines().map(|l| l.split_once('\t').unwrap().1).collect();
    assert_eq!(
        lines,
        ["GitHub\tsam", "Nopass\tx", "Visa •••• 4242\t04/27", "Wifi"]
    );
    assert_eq!(a.run(&["get", "github"]), "github-secret-444\n");
    assert_eq!(a.run(&["get", "wifi"]), "wifi-secret-666\n");
    assert_eq!(
        a.run(&["get", "github", "-f", "recovery-code"]),
        "recovery-secret-333\n"
    );
    assert_eq!(a.run(&["get", "github", "-f", "url-2"]), "https://gh.io\n");
    assert_eq!(a.run(&["get", "visa"]), "4242424242424242\n");
    assert_eq!(a.run(&["get", "visa", "-f", "cvv"]), "555\n");
    let show = a.try_run(&["show", "github"]);
    assert!(show.status.success());
    // Secret fields are masked (notes are not secret; ids are hex, so
    // digit-only values could appear by chance).
    let show = String::from_utf8(show.stdout).unwrap();
    assert!(
        !secrets
            .iter()
            .filter(|s| s.len() > 4 && !s.starts_with("notes"))
            .any(|s| show.contains(s)),
        "{show}"
    );
    assert!(
        show.contains("favorite       yes\n") && show.contains("tags           Work\n"),
        "{show}"
    );
    assert_eq!(a.run(&["tags"]), "Work\t1\n");
    assert!(a.run(&["items", "--favorites"]).contains("\tGitHub\tsam\n"));
    assert!(a.run(&["ls", "--tag", "work"]).contains("\tGitHub\tsam\n"));

    // Importing again changes nothing.
    let output = a.try_run(&["import", file.to_str().unwrap()]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.starts_with("imported 0 from Bitwarden (logins 0, cards 0)\nskipped 4 duplicates\n"),
        "{stdout}"
    );
    assert_eq!(a.run(&["ls"]).lines().count(), 4);

    // From stdin, into another vault.
    a.run(&["init", "work"]);
    let output = a.try_run_stdin(&["-v", "work", "import", "-"], BITWARDEN_EXPORT);
    assert!(output.status.success());
    no_secrets(&output);
    assert_eq!(a.run(&["-v", "work", "ls"]).lines().count(), 4);
    assert_eq!(a.run(&["ls"]).lines().count(), 4);

    let encrypted = a.path("encrypted.json");
    std::fs::write(
        &encrypted,
        r#"{"encrypted": true, "passwordProtected": true, "salt": "x", "data": "2.y"}"#,
    )
    .unwrap();
    let err = a.fail(&["import", encrypted.to_str().unwrap()]);
    assert!(
        err.contains("this is an encrypted export; export as unencrypted .json"),
        "{err}"
    );
}

#[test]
fn import_keepass_with_a_key_file_only() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let key_path = a.path("test.key");
    std::fs::write(&key_path, [7u8; 32]).unwrap();
    let path = a.path("test.kdbx");
    let mut database = Database::new();
    {
        let mut root = database.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected("Title", "Saved");
        entry.set_protected("Password", "hunter2");
    }
    let mut key_file = std::fs::File::open(&key_path).unwrap();
    database
        .save(
            &mut std::fs::File::create(&path).unwrap(),
            DatabaseKey::new().with_keyfile(&mut key_file).unwrap(),
        )
        .unwrap();

    let output = a.try_run(&[
        "import",
        path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.starts_with("imported 1 from KeePass"), "{stdout}");
    assert_eq!(a.run(&["get", "saved"]), "hunter2\n");
}

#[test]
fn watch_prints_changes_as_json_lines() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let vault = a.run(&["vault", "ls"]);
    let short = vault.split('\t').nth(1).unwrap().to_string();
    let mut child = a
        .cmd(&["debug", "watch"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    // Each command here is also an Activity entry, and item/unlock changes
    // refresh the background health memo; those come in between.
    let next = || -> serde_json::Value {
        loop {
            let line = rx.recv_timeout(Duration::from_secs(30)).expect("a change");
            let change: serde_json::Value =
                serde_json::from_str(&line).unwrap_or_else(|e| panic!("{line:?} is not JSON: {e}"));
            if change != serde_json::json!({"change": "activity"})
                && change != serde_json::json!({"change": "health"})
            {
                return change;
            }
        }
    };
    assert_eq!(next(), serde_json::json!({"change": "watching"}));

    new(
        &a,
        &["login", "username=sam", "url=github.com", "password=pw"],
    );
    let items = next();
    assert_eq!(items["change"], "items");
    assert!(
        items["vault"].as_str().unwrap().starts_with(&short),
        "{items}"
    );
    a.run(&["lock"]);
    assert_eq!(next(), serde_json::json!({"change": "locked"}));
    a.run(&["unlock"]);
    assert_eq!(next(), serde_json::json!({"change": "unlocked"}));
    a.run(&["debug", "daemon", "stop"]);
    assert_eq!(next(), serde_json::json!({"change": "stopping"}));
    assert!(wait(&mut child, Duration::from_secs(10)).success());
    assert!(
        rx.recv_timeout(Duration::from_secs(1)).is_err(),
        "the stream ended"
    );
}

const EXTENSION: &str = "chrome-extension://jhocodkhpifjndffenppfmdkmiolngal/";

/// `deadbolt browser-host`, run as a browser runs it: the extension's origin
/// as the only argument, length-prefixed JSON both ways.
struct Host {
    child: Child,
    stdin: std::process::ChildStdin,
    messages: mpsc::Receiver<serde_json::Value>,
    /// `changed` messages that arrived while waiting for a reply.
    pushed: Vec<serde_json::Value>,
    next_id: u64,
}

impl Host {
    fn start(device: &Device) -> Self {
        Self::start_of(device, BIN.as_ref())
    }

    /// `start` with another copy of deadbolt as the host.
    fn start_of(device: &Device, program: &std::path::Path) -> Self {
        Self::spawn(device.cmd_of(program, &[EXTENSION]))
    }

    /// `start`, as a browser runs it: it serves nothing from the vault
    /// until the extension names its profile.
    fn start_profiled(device: &Device) -> Self {
        let mut cmd = device.cmd(&[EXTENSION]);
        cmd.env_remove("DEADBOLT_TEST_UNPROFILED_HOST");
        Self::spawn(cmd)
    }

    fn spawn(mut cmd: Command) -> Self {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let (tx, messages) = mpsc::channel();
        std::thread::spawn(move || {
            loop {
                let mut prefix = [0u8; 4];
                if stdout.read_exact(&mut prefix).is_err() {
                    break;
                }
                let len = u32::from_ne_bytes(prefix) as usize;
                assert!(len <= 1024 * 1024, "a message over the browser's limit");
                let mut body = vec![0u8; len];
                stdout.read_exact(&mut body).unwrap();
                let text = String::from_utf8(body).unwrap();
                eprintln!("host -> {text}");
                if tx.send(serde_json::from_str(&text).unwrap()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            stdin,
            messages,
            pushed: Vec::new(),
            next_id: 0,
        }
    }

    fn send_raw(&mut self, body: &[u8]) {
        let len = u32::try_from(body.len()).unwrap();
        self.stdin.write_all(&len.to_ne_bytes()).unwrap();
        self.stdin.write_all(body).unwrap();
        self.stdin.flush().unwrap();
    }

    fn recv(&self, timeout: Duration) -> Option<serde_json::Value> {
        self.messages.recv_timeout(timeout).ok()
    }

    /// The next reply, keeping pushes aside.
    fn reply(&mut self) -> serde_json::Value {
        loop {
            let message = self.recv(Duration::from_secs(30)).expect("a reply");
            if matches!(message["type"].as_str(), Some("changed" | "login")) {
                self.pushed.push(message);
            } else {
                return message;
            }
        }
    }

    /// The next `login` push matching `pred`, checking set-aside pushes first.
    fn login_push(
        &mut self,
        mut pred: impl FnMut(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        if let Some(pos) = self
            .pushed
            .iter()
            .position(|m| m["type"] == "login" && pred(m))
        {
            return self.pushed.remove(pos);
        }
        loop {
            let message = self
                .recv(Duration::from_secs(30))
                .expect("expected login push");
            if message["type"] == "login" && pred(&message) {
                return message;
            }
            self.pushed.push(message);
        }
    }

    /// Sends `request` with a fresh id and returns the reply to it.
    fn ask(&mut self, mut request: serde_json::Value) -> serde_json::Value {
        self.next_id += 1;
        let id = format!("r{}", self.next_id);
        request["id"] = id.clone().into();
        self.send_raw(request.to_string().as_bytes());
        let reply = self.reply();
        assert_eq!(reply["id"], id, "{reply}");
        reply
    }

    /// The next `changed` push, from those set aside first.
    fn pushed(&mut self, timeout: Duration) -> Option<serde_json::Value> {
        if let Some(pos) = self.pushed.iter().position(|m| m["type"] == "changed") {
            return Some(self.pushed.remove(pos));
        }
        let message = self.recv(timeout)?;
        assert_eq!(message["type"], "changed", "{message}");
        Some(message)
    }

    /// Hangs up as the browser does, and expects the host to exit cleanly.
    fn close(self) {
        let Self {
            mut child, stdin, ..
        } = self;
        drop(stdin);
        assert!(wait(&mut child, Duration::from_secs(10)).success());
    }
}

fn list(host: &mut Host, origin: &str) -> serde_json::Value {
    let reply = host.ask(serde_json::json!({"type": "list", "origin": origin}));
    assert_eq!(reply["type"], "list", "{reply}");
    reply
}

fn refs(reply: &serde_json::Value) -> Vec<String> {
    reply["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["ref"].as_str().unwrap().to_string())
        .collect()
}

fn assert_error(reply: &serde_json::Value, code: &str) {
    assert_eq!(reply["type"], "error", "{reply}");
    assert_eq!(reply["code"], code, "{reply}");
}

const OTP_SECRET: &str = "JBSWY3DPEHPK3PXP";

#[test]
fn browser_host_lists_and_fills_only_for_the_page_site() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "username=sam",
            "url=github.com",
            "password=hunter2",
            &format!("otp={OTP_SECRET}"),
        ],
    );
    new(
        &a,
        &[
            "login",
            "username=alex",
            "url=https://gitlab.com",
            "password=gl-pw",
        ],
    );
    new(
        &a,
        &[
            "login",
            "username=evil",
            "url=https://github.com.evil.com",
            "password=evil-pw",
        ],
    );
    let mut host = Host::start(&a);

    let hello = host.ask(serde_json::json!({"type": "hello"}));
    assert_eq!(hello["type"], "hello", "{hello}");
    assert_eq!(hello["status"], "ready");
    assert_eq!(hello["protocol"], deadbolt_proto::BROWSER_PROTOCOL_VERSION);
    assert_eq!(
        hello["capabilities"],
        serde_json::json!([
            "list",
            "fill",
            "check",
            "save",
            "generate",
            "passkeys",
            "learn",
            "learn-files",
            "forms",
            "save-form",
            "unlock-prompt",
            "open-app",
            "site-recipe",
            "card-copy",
            "agent-login"
        ])
    );

    // Only the github.com login, on github.com and its subdomains, and no
    // values in the list.
    let github = list(&mut host, "https://github.com");
    assert_eq!(github["site"], "github.com");
    let accounts = github["accounts"].as_array().unwrap();
    assert_eq!(accounts.len(), 1, "{github}");
    assert_eq!(accounts[0]["username"], "sam");
    assert_eq!(accounts[0]["title"], "github.com");
    assert_eq!(accounts[0]["vault"], "personal");
    assert_eq!(accounts[0]["hasPassword"], true);
    assert_eq!(accounts[0]["hasTotp"], true);
    assert_eq!(
        accounts[0]["urls"],
        serde_json::json!(["https://github.com"])
    );
    let text = github.to_string();
    for secret in ["hunter2", OTP_SECRET, "gl-pw", "evil-pw"] {
        assert!(!text.contains(secret), "the list holds {secret}: {text}");
    }
    let github_ref = accounts[0]["ref"].as_str().unwrap().to_string();
    assert_eq!(
        refs(&list(&mut host, "https://gist.github.com:8443")),
        std::slice::from_ref(&github_ref)
    );
    let gitlab_ref = refs(&list(&mut host, "https://gitlab.com")).pop().unwrap();
    assert!(refs(&list(&mut host, "https://evilgithub.com")).is_empty());
    assert_eq!(
        refs(&list(&mut host, "https://github.com.evil.com")).len(),
        1
    );

    let fill = host.ask(serde_json::json!({
        "type": "fill", "origin": "https://github.com", "ref": github_ref,
        "want": ["username", "password", "totp"],
    }));
    assert_eq!(fill["type"], "fill", "{fill}");
    assert_eq!(fill["username"], "sam");
    assert_eq!(fill["password"], "hunter2");
    let totp = fill["totp"].as_str().unwrap();
    assert!(
        totp.len() == 6 && totp.bytes().all(|b| b.is_ascii_digit()),
        "{fill}"
    );
    let only = host.ask(serde_json::json!({
        "type": "fill", "origin": "https://github.com", "ref": github_ref, "want": ["password"],
    }));
    assert_eq!(
        only,
        serde_json::json!({"id": only["id"], "type": "fill", "password": "hunter2"})
    );

    // Another site's login, from this page or a lookalike, is refused.
    for (origin, login) in [
        ("https://github.com", &gitlab_ref),
        ("https://gitlab.com", &github_ref),
        ("https://github.com.evil.com", &github_ref),
        ("https://evilgithub.com", &github_ref),
    ] {
        let reply = host.ask(serde_json::json!({
            "type": "fill", "origin": origin, "ref": login, "want": ["password"],
        }));
        assert_error(&reply, "domain_mismatch");
        assert!(!reply.to_string().contains("pw"), "{reply}");
    }
    let (vault, _) = github_ref.split_once(':').unwrap();
    let missing = format!("{vault}:{}", "0".repeat(32));
    let reply = host.ask(serde_json::json!({
        "type": "fill", "origin": "https://github.com", "ref": missing, "want": ["password"],
    }));
    assert_error(&reply, "not_found");

    // Pages that get nothing: not https, not a site of their own.
    for origin in [
        "http://github.com",
        "https://github.io",
        "github.com",
        "javascript:alert(1)",
        EXTENSION,
    ] {
        let reply = host.ask(serde_json::json!({"type": "list", "origin": origin}));
        assert_error(&reply, "bad_request");
        let reply = host.ask(serde_json::json!({
            "type": "fill", "origin": origin, "ref": github_ref, "want": ["password"],
        }));
        assert_error(&reply, "bad_request");
    }
    let reply = host.ask(serde_json::json!({
        "type": "fill", "origin": "https://github.com", "ref": "1234", "want": ["password"],
    }));
    assert_error(&reply, "bad_request");
    let reply = host.ask(serde_json::json!({
        "type": "fill", "origin": "https://github.com", "ref": github_ref, "want": [],
    }));
    assert_error(&reply, "bad_request");
    let reply = host.ask(serde_json::json!({"type": "unlock", "passphrase": "x"}));
    assert_error(&reply, "bad_request");
    host.close();
}

/// A form taught on a page comes back with its login there, on that exact
/// origin only; a recipe that isn't one, or a login of another site, is
/// refused; and none clears it.
#[test]
fn browser_host_keeps_and_clears_taught_forms() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "username=sam",
            "url=bank.example",
            "password=hunter2",
        ],
    );
    new(
        &a,
        &[
            "login",
            "username=alex",
            "url=other.example",
            "password=pw2",
        ],
    );
    let mut host = Host::start(&a);
    let origin = "https://portal.bank.example";
    let bank = refs(&list(&mut host, origin)).pop().unwrap();
    let other = refs(&list(&mut host, "https://other.example"))
        .pop()
        .unwrap();
    let recipe = format!(
        r#"{{"v":1,"origin":"{origin}","pathPattern":"/signon","clusterFingerprint":"9f2c41d0","slots":[{{"role":"username","name":"txt1","nthInput":0}}]}}"#
    );
    let saved = host.ask(serde_json::json!({
        "type": "save-recipe", "origin": origin, "ref": bank, "recipe": recipe,
    }));
    assert_eq!(saved["type"], "save-recipe", "{saved}");
    let listed = list(&mut host, origin);
    assert_eq!(listed["accounts"][0]["recipe"], recipe.as_str(), "{listed}");
    let elsewhere = list(&mut host, "https://bank.example");
    assert!(
        elsewhere["accounts"][0].get("recipe").is_none(),
        "{elsewhere}"
    );
    // `show` leaves the browser's bookkeeping out unless asked to reveal everything.
    let show = a.run(&["show", "bank.example"]);
    assert!(!show.contains("autofill-recipe"), "{show}");
    assert!(show.contains("sam"), "{show}");
    let revealed = a.run(&["show", "--reveal", "bank.example"]);
    assert!(revealed.contains("autofill-recipe"), "{revealed}");

    let reply = host.ask(serde_json::json!({
        "type": "save-recipe", "origin": origin, "ref": other, "recipe": recipe,
    }));
    assert_error(&reply, "domain_mismatch");
    let big = recipe.replace("/signon", &format!("/{}", "a".repeat(600)));
    let reply = host.ask(serde_json::json!({
        "type": "save-recipe", "origin": origin, "ref": bank, "recipe": big,
    }));
    assert_error(&reply, "bad_request");
    let unknown = recipe.replacen(r#""v":1,"#, r#""v":1,"password":"hunter2","#, 1);
    let reply = host.ask(serde_json::json!({
        "type": "save-recipe", "origin": origin, "ref": bank, "recipe": unknown,
    }));
    assert_eq!(reply["type"], "error", "{reply}");

    let cleared =
        host.ask(serde_json::json!({"type": "save-recipe", "origin": origin, "ref": bank}));
    assert_eq!(cleared["type"], "save-recipe", "{cleared}");
    let listed = list(&mut host, origin);
    assert!(listed["accounts"][0].get("recipe").is_none(), "{listed}");
    host.close();
}

#[test]
fn browser_host_checks_and_saves_logins() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "username=Sam",
            "url=github.com",
            "password=hunter2",
        ],
    );
    let mut host = Host::start(&a);
    let github_ref = refs(&list(&mut host, "https://github.com")).pop().unwrap();

    let check = |host: &mut Host, origin: &str, username: &str, password: &str| {
        let reply = host.ask(serde_json::json!({
            "type": "check", "origin": origin, "username": username, "password": password,
        }));
        assert_eq!(reply["type"], "check", "{reply}");
        assert!(!reply.to_string().contains("hunter2"), "{reply}");
        (
            reply["status"].as_str().unwrap().to_string(),
            reply["matches"].clone(),
        )
    };
    let refs_of = |r: &str| serde_json::json!([r]);
    assert_eq!(
        check(&mut host, "https://github.com", " sAM ", "hunter2"),
        ("same".into(), refs_of(&github_ref))
    );
    assert_eq!(
        check(&mut host, "https://github.com", "sam", "hunter3"),
        ("update".into(), refs_of(&github_ref))
    );
    assert_eq!(
        check(&mut host, "https://github.com", "octocat", "hunter2"),
        ("new".into(), serde_json::json!([]))
    );
    // The same login on another site is new there.
    assert_eq!(
        check(&mut host, "https://gitlab.com", "sam", "hunter2"),
        ("new".into(), serde_json::json!([]))
    );
    let reply = host.ask(serde_json::json!({
        "type": "check", "origin": "https://github.com", "username": "sam", "password": "",
    }));
    assert_error(&reply, "bad_request");

    // A new login goes to the default vault.
    let saved = host.ask(serde_json::json!({
        "type": "save", "origin": "https://example.com",
        "entry": {"title": "example.com", "url": "https://example.com/login",
                  "username": "alex", "password": "first-pw"},
    }));
    assert_eq!(saved["type"], "save", "{saved}");
    assert_eq!(saved["created"], true);
    let example_ref = saved["ref"].as_str().unwrap().to_string();
    assert_eq!(
        refs(&list(&mut host, "https://www.example.com")),
        std::slice::from_ref(&example_ref)
    );
    assert_eq!(a.run(&["get", "example"]), "first-pw\n");
    assert_eq!(a.run(&["get", "example", "-f", "username"]), "alex\n");
    assert_eq!(
        check(&mut host, "https://example.com", "alex", "first-pw").0,
        "same"
    );

    // With a ref, only that login's password changes.
    let updated = host.ask(serde_json::json!({
        "type": "save", "origin": "https://example.com", "ref": example_ref,
        "entry": {"title": "example.com", "url": "https://example.com",
                  "username": "alex", "password": "second-pw"},
    }));
    assert_eq!(
        updated,
        serde_json::json!({"id": updated["id"], "type": "save", "ref": example_ref, "created": false})
    );
    assert_eq!(a.run(&["get", "example"]), "second-pw\n");

    // Never another site's login, nor a URL off the page's site.
    let reply = host.ask(serde_json::json!({
        "type": "save", "origin": "https://example.com", "ref": github_ref,
        "entry": {"title": "example.com", "url": "https://example.com",
                  "username": "sam", "password": "stolen"},
    }));
    assert_error(&reply, "domain_mismatch");
    assert_eq!(a.run(&["get", "github"]), "hunter2\n");
    let reply = host.ask(serde_json::json!({
        "type": "save", "origin": "https://example.com",
        "entry": {"title": "github.com", "url": "https://github.com",
                  "username": "sam", "password": "stolen"},
    }));
    assert_error(&reply, "domain_mismatch");
    assert!(
        a.fail(&["get", "github", "sam", "stolen"])
            .contains("no item")
    );
    let reply = host.ask(serde_json::json!({
        "type": "save", "origin": "https://example.com",
        "entry": {"title": "", "url": "https://example.com", "username": "alex", "password": "pw"},
    }));
    assert_error(&reply, "bad_request");

    // Page titles become item names the vault takes.
    let saved = host.ask(serde_json::json!({
        "type": "save", "origin": "https://news.example.net",
        "entry": {"title": "News\t\u{7} —\n Sign in", "url": "https://news.example.net/login",
                  "username": "alex", "password": "news-pw"},
    }));
    assert_eq!(saved["created"], true, "{saved}");
    let news = list(&mut host, "https://news.example.net");
    assert_eq!(news["accounts"][0]["title"], "News — Sign in", "{news}");
    let long = "t".repeat(128);
    let saved = host.ask(serde_json::json!({
        "type": "save", "origin": "https://long.example.dev",
        "entry": {"title": long, "url": "https://long.example.dev", "username": "alex", "password": "pw"},
    }));
    assert_eq!(saved["created"], true, "{saved}");
    let reply = host.ask(serde_json::json!({
        "type": "save", "origin": "https://long.example.dev",
        "entry": {"title": format!("{long}t"), "url": "https://long.example.dev", "username": "alex", "password": "pw"},
    }));
    assert_error(&reply, "bad_request");

    // Only secure pages' URLs are saved, and no spaces.
    for url in [
        "javascript:alert(1)//example.com",
        "data:text/html,example.com",
        "ftp://example.com",
        "http://example.com",
        "example.com",
        "https://example.com/a b",
    ] {
        let reply = host.ask(serde_json::json!({
            "type": "save", "origin": "https://example.com",
            "entry": {"title": "Example", "url": url, "username": "new", "password": "pw"},
        }));
        assert_error(&reply, "bad_request");
    }
    let saved = host.ask(serde_json::json!({
        "type": "save", "origin": "https://trim.example.io",
        "entry": {"title": "Trim", "url": "  https://trim.example.io/login\n",
                  "username": "alex", "password": "pw"},
    }));
    assert_eq!(saved["created"], true, "{saved}");
    assert_eq!(
        list(&mut host, "https://trim.example.io")["accounts"][0]["urls"],
        serde_json::json!(["https://trim.example.io/login"])
    );
    host.close();
}

/// A generated password waits in the daemon, for its page's origin only:
/// as a candidate until the extension says it went into the page, then
/// until it's saved. Nothing is saved before, locking forgets it, and rules
/// that allow only weak passwords get none.
#[test]
fn browser_host_generates_passwords_and_holds_them_until_saved() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let mut host = Host::start(&a);
    let origin = "https://shop.example.com";
    let generate = |host: &mut Host, extra: serde_json::Value| {
        let mut request = serde_json::json!({"type": "generate", "origin": origin});
        request
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        host.ask(request)
    };
    let field = serde_json::json!({"maxLength": 16, "rules": "required: digit; required: [!]; allowed: lower"});
    let checked =
        host.ask(serde_json::json!({"type": "generate-check", "origin": origin, "maxLength": 16}));
    assert_eq!(checked["type"], "generate-check", "{checked}");
    let pin = serde_json::json!({"type": "generate-check", "origin": origin, "maxLength": 6, "allowed": "0123456789"});
    assert_error(&host.ask(pin), "weak");
    assert_error(
        &generate(
            &mut host,
            serde_json::json!({"maxLength": 4, "allowed": "0123456789"}),
        ),
        "weak",
    );
    let made = generate(&mut host, field);
    assert_eq!(made["type"], "generate", "{made}");
    let password = made["password"].as_str().unwrap().to_string();
    let id = made["generated"].as_str().unwrap().to_string();
    assert_eq!(password.len(), 16);
    assert!(
        password
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'!')
    );
    assert!(password.contains('!') && password.bytes().any(|b| b.is_ascii_digit()));
    assert_eq!(a.run(&["ls"]), "", "nothing saved");
    let impossible = generate(
        &mut host,
        serde_json::json!({"minLength": 30, "maxLength": 8}),
    );
    assert_error(&impossible, "failed");

    // A candidate names nothing until it's in the page.
    let check = serde_json::json!({
        "type": "check", "origin": origin, "username": "alex", "generated": id,
    });
    assert_error(&host.ask(check.clone()), "not_found");
    let keep = |host: &mut Host, origin: &str, id: &serde_json::Value| {
        host.ask(serde_json::json!({"type": "generate-keep", "origin": origin, "generated": id}))
    };
    assert_error(
        &keep(&mut host, "https://www.example.com", &made["generated"]),
        "not_found",
    );
    assert_eq!(
        keep(&mut host, origin, &made["generated"])["type"],
        "generate-keep"
    );
    let reply = host.ask(check);
    assert_eq!(reply["status"], "new", "{reply}");
    // A dropped candidate is gone.
    let dropped = generate(&mut host, serde_json::json!({}));
    let reply = host.ask(serde_json::json!({"type": "generate-drop", "origin": origin, "generated": dropped["generated"]}));
    assert_eq!(reply["type"], "generate-drop", "{reply}");
    assert_error(&keep(&mut host, origin, &dropped["generated"]), "not_found");
    let reply = host.ask(serde_json::json!({
        "type": "check", "origin": origin, "username": "alex", "generated": id, "password": "x",
    }));
    assert_error(&reply, "bad_request");
    // Another origin, even on the same site, can't use it.
    let entry = serde_json::json!({"title": "Shop", "url": "https://shop.example.com/join",
                                   "username": "alex", "generated": id});
    let reply = host.ask(serde_json::json!({
        "type": "save", "origin": "https://www.example.com", "entry": entry,
    }));
    assert_error(&reply, "not_found");
    let saved = host.ask(serde_json::json!({"type": "save", "origin": origin, "entry": entry}));
    assert_eq!(saved["created"], true, "{saved}");
    assert_eq!(a.run(&["get", "shop"]), format!("{password}\n"));
    let reply = host.ask(serde_json::json!({"type": "save", "origin": origin, "entry": entry}));
    assert_error(&reply, "not_found");

    let made = generate(&mut host, serde_json::json!({}));
    assert_eq!(made["password"].as_str().unwrap().len(), 20);
    keep(&mut host, origin, &made["generated"]);
    a.run(&["lock"]);
    a.run(&["unlock"]);
    let reply = host.ask(serde_json::json!({
        "type": "check", "origin": origin, "username": "alex", "generated": made["generated"],
    }));
    assert_error(&reply, "not_found");
    host.close();
}

/// Checks guess passwords and fills hand them out: a runaway caller gets
/// a burst, then slows down.
#[test]
fn browser_host_rate_limits_checks_and_fills() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "username=sam",
            "url=github.com",
            "password=hunter2",
        ],
    );
    let mut host = Host::start(&a);
    let github_ref = refs(&list(&mut host, "https://github.com")).pop().unwrap();
    let check = serde_json::json!({
        "type": "check", "origin": "https://github.com", "username": "sam", "password": "guess",
    });
    let fill = serde_json::json!({
        "type": "fill", "origin": "https://github.com", "ref": github_ref, "want": ["password"],
    });
    for (request, burst) in [(check, 20), (fill, 60)] {
        let mut answered = 0;
        loop {
            let reply = host.ask(request.clone());
            if reply["type"] == "error" {
                assert_error(&reply, "rate_limited");
                break;
            }
            answered += 1;
            assert!(answered < burst * 3, "never limited: {request}");
        }
        assert!(answered >= burst, "limited after {answered}: {request}");
    }
    // Lists aren't limited.
    for _ in 0..100 {
        list(&mut host, "https://github.com");
    }
    host.close();
}

/// The browser hanging up mid-reply ends the host, not a SIGPIPE.
#[test]
fn browser_host_survives_a_closed_pipe() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let mut child = a
        .cmd(&[EXTENSION])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let mut stdin = child.stdin.take().unwrap();
    let hello = br#"{"id":1,"type":"hello"}"#;
    stdin
        .write_all(&u32::try_from(hello.len()).unwrap().to_ne_bytes())
        .unwrap();
    stdin.write_all(hello).unwrap();
    stdin.flush().unwrap();
    let status = wait(&mut child, Duration::from_secs(30));
    assert!(status.success(), "{status:?}");
    drop(stdin);
}

#[test]
fn browser_host_frames_and_refusals() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let mut host = Host::start(&a);

    // A message over the limit is skipped whole; the connection carries on.
    let mut big = br#"{"id":"big","type":"list","origin":""#.to_vec();
    big.resize(70_000, b'a');
    big.extend_from_slice(br#""}"#);
    host.send_raw(&big);
    let reply = host.reply();
    assert_error(&reply, "bad_request");
    assert_eq!(reply["id"], serde_json::Value::Null);
    host.send_raw(b"not json");
    let reply = host.reply();
    assert_error(&reply, "bad_request");
    assert_eq!(reply["id"], serde_json::Value::Null);
    host.send_raw(br#"{"type":"hello"}"#);
    assert_error(&host.reply(), "bad_request");
    host.send_raw(br#"{"id":7,"type":"hello"}"#);
    let reply = host.reply();
    assert_eq!(reply["id"], 7);
    assert_eq!(reply["status"], "ready");
    // Many requests on one connection, answered in order.
    for _ in 0..20 {
        let reply = host.ask(serde_json::json!({"type": "list", "origin": "https://github.com"}));
        assert_eq!(reply["accounts"], serde_json::json!([]));
    }
    host.close();

    // Only the Deadbolt extension may run the host.
    for args in [
        &["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"][..],
        &[
            "browser-host",
            "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/",
        ],
        &["browser-host", "https://github.com"],
    ] {
        let output = a.try_run(args);
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("only the Deadbolt extension"),
            "{args:?}"
        );
    }
}

#[test]
fn browser_host_when_locked_or_not_set_up() {
    let fresh = Device::new();
    let mut host = Host::start(&fresh);
    let hello = host.ask(serde_json::json!({"type": "hello"}));
    assert_eq!(hello["status"], "not-set-up", "{hello}");
    let reply = host.ask(serde_json::json!({"type": "list", "origin": "https://github.com"}));
    assert_error(&reply, "locked");
    host.close();

    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "username=sam",
            "url=github.com",
            "password=hunter2",
        ],
    );
    let mut host = Host::start(&a);
    let github_ref = refs(&list(&mut host, "https://github.com")).pop().unwrap();
    a.run(&["lock"]);
    let hello = host.ask(serde_json::json!({"type": "hello"}));
    assert_eq!(hello["status"], "locked", "{hello}");
    assert_eq!(hello["detail"], "Unlock Deadbolt to fill passwords");
    for request in [
        serde_json::json!({"type": "list", "origin": "https://github.com"}),
        serde_json::json!({"type": "fill", "origin": "https://github.com", "ref": github_ref, "want": ["password"]}),
        serde_json::json!({"type": "check", "origin": "https://github.com", "username": "sam", "password": "x"}),
        serde_json::json!({"type": "save", "origin": "https://github.com",
            "entry": {"title": "github.com", "url": "https://github.com", "username": "sam", "password": "x"}}),
    ] {
        assert_error(&host.ask(request), "locked");
    }
    // A stopped daemon is locked too, and the host never starts one but
    // for hello, nor prompts.
    a.run(&["debug", "daemon", "stop"]);
    assert_error(
        &host.ask(serde_json::json!({"type": "list", "origin": "https://github.com"})),
        "locked",
    );
    assert!(a.daemon_pid().is_none());
    host.close();
}

/// The daemon hello starts isn't news.
#[test]
fn browser_host_announces_only_daemons_that_come_back() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    a.run(&["debug", "daemon", "stop"]);
    let mut host = Host::start(&a);
    let hello = host.ask(serde_json::json!({"type": "hello"}));
    assert_eq!(hello["status"], "locked", "{hello}");
    // The watcher looks for a daemon every 2 s.
    if let Some(message) = host.pushed(Duration::from_secs(5)) {
        panic!("pushed {message}");
    }
    a.run(&["unlock"]);
    assert_eq!(
        host.pushed(Duration::from_secs(30)).unwrap()["change"],
        "unlocked"
    );
    host.close();
}

#[test]
fn browser_host_pushes_changes() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let mut host = Host::start(&a);
    assert_eq!(
        host.ask(serde_json::json!({"type": "hello"}))["status"],
        "ready"
    );
    // The watch connects on its own; wait until an edit shows up. Edits are
    // all it pushes: no `started` for the daemon hello found running.
    let mut n = 0;
    eventually("the host to watch the daemon", || {
        n += 1;
        new(
            &a,
            &["login", &format!("url=site{n}.example"), "password=pw"],
        );
        host.pushed(Duration::from_secs(1))
            .is_some_and(|m| m["change"] == "items")
    });
    while let Some(message) = host.pushed(Duration::from_millis(500)) {
        assert_eq!(message["change"], "items", "{message}");
    }

    let change = |host: &mut Host| {
        host.pushed(Duration::from_secs(30)).expect("a change")["change"]
            .as_str()
            .unwrap()
            .to_string()
    };
    a.run(&["lock"]);
    assert_eq!(change(&mut host), "locked");
    a.run(&["unlock"]);
    assert_eq!(change(&mut host), "unlocked");
    a.run(&["debug", "daemon", "stop"]);
    assert_eq!(change(&mut host), "stopped");
    a.run(&["unlock"]);
    assert_eq!(change(&mut host), "started");
    host.close();
}

/// Listing pages and checking typed logins, as a browser does on every
/// page, doesn't hold the vault open; filling does.
#[test]
fn browser_lookups_do_not_hold_off_the_idle_lock() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "username=sam",
            "url=github.com",
            "password=hunter2",
        ],
    );
    let mut host = Host::start(&a);
    let github_ref = refs(&list(&mut host, "https://github.com")).pop().unwrap();

    a.run(&["unlock", "--timeout", "2s"]);
    let start = Instant::now();
    loop {
        let reply = host.ask(serde_json::json!({"type": "list", "origin": "https://github.com"}));
        if reply["type"] == "error" {
            assert_error(&reply, "locked");
            break;
        }
        host.ask(serde_json::json!({
            "type": "check", "origin": "https://github.com", "username": "sam", "password": "x",
        }));
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "still unlocked while pages are looked at"
        );
        std::thread::sleep(Duration::from_millis(250));
    }

    a.run(&["unlock", "--timeout", "2s"]);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(4) {
        let fill = host.ask(serde_json::json!({
            "type": "fill", "origin": "https://github.com", "ref": github_ref, "want": ["password"],
        }));
        assert_eq!(fill["password"], "hunter2", "locked while filling");
        std::thread::sleep(Duration::from_millis(250));
    }
    host.close();
}

#[test]
fn browser_install_registers_the_host() {
    let a = Device::new();
    let home = a.path("user");
    let browsers = |dir: &str| -> Vec<(&'static str, PathBuf)> {
        let base = if cfg!(target_os = "macos") {
            home.join("Library/Application Support")
        } else {
            a.path("config")
        };
        let names: &[(&str, &str)] = if cfg!(target_os = "macos") {
            &[
                ("Chrome", "Google/Chrome"),
                ("Brave", "BraveSoftware/Brave-Browser"),
                ("Arc", "Arc/User Data"),
                ("Edge", "Microsoft Edge"),
                ("Chromium", "Chromium"),
                ("Helium", "net.imput.helium"),
            ]
        } else {
            &[
                ("Chrome", "google-chrome"),
                ("Brave", "BraveSoftware/Brave-Browser"),
                ("Edge", "microsoft-edge"),
                ("Chromium", "chromium"),
                ("Helium", "net.imput.helium"),
            ]
        };
        names
            .iter()
            .map(|(name, path)| (*name, base.join(path).join(dir)))
            .collect()
    };
    let manifests: Vec<(&str, PathBuf)> =
        browsers("NativeMessagingHosts/anomaly.deadbolt.browser.json");
    let run = |args: &[&str]| a.output(a.cmd(args).env("HOME", &home));

    // Nothing installed: say so rather than guess.
    let output = run(&["browser", "install"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--browser"));

    // By default, only the browsers that are here.
    let (chrome, chrome_manifest) = &manifests[0];
    std::fs::create_dir_all(chrome_manifest.parent().unwrap().parent().unwrap()).unwrap();
    let output = run(&["browser", "install"]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains(&format!("{chrome}: wrote {}", chrome_manifest.display())),
        "{stdout}"
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(chrome_manifest).unwrap()).unwrap();
    assert_eq!(manifest["name"], "anomaly.deadbolt.browser");
    assert_eq!(manifest["type"], "stdio");
    assert_eq!(manifest["allowed_origins"], serde_json::json!([EXTENSION]));
    let path = PathBuf::from(manifest["path"].as_str().unwrap());
    assert!(path.is_absolute());
    assert_eq!(
        std::fs::canonicalize(&path).unwrap(),
        std::fs::canonicalize(BIN).unwrap()
    );
    for (_, other) in &manifests[1..] {
        assert!(!other.exists(), "{}", other.display());
    }

    // Every browser on request, then gone again.
    assert!(
        run(&["browser", "install", "--browser", "all"])
            .status
            .success()
    );
    for (_, manifest) in &manifests {
        assert!(manifest.is_file(), "{}", manifest.display());
    }
    let output = run(&["browser", "uninstall"]);
    assert!(output.status.success());
    for (_, manifest) in &manifests {
        assert!(!manifest.exists(), "{}", manifest.display());
    }
    let output = run(&["browser", "uninstall"]);
    assert!(String::from_utf8_lossy(&output.stdout).contains("wasn't registered"));
}

fn unb64(text: &str) -> Vec<u8> {
    data_encoding::BASE64URL_NOPAD
        .decode(text.as_bytes())
        .unwrap()
}

#[test]
fn browser_host_registers_and_signs_in_with_passkeys() {
    use p256::ecdsa::signature::Verifier;
    use p256::pkcs8::DecodePublicKey;
    use sha2::Digest;

    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let mut host = Host::start(&a);
    let challenge = "AAECAwQFBgcICQoLDA0ODw";
    let origin = "https://login.example.com";
    let passkeys = |host: &mut Host, origin: &str, rp: &str| {
        let reply = host.ask(serde_json::json!({
            "type": "passkey-list", "origin": origin, "rpId": rp,
        }));
        assert_eq!(reply["type"], "passkeys", "{reply}");
        reply
    };
    let listed = passkeys(&mut host, origin, "example.com");
    assert_eq!(listed["rpId"], "example.com");
    assert_eq!(listed["canVerify"], false, "no Touch ID here");
    assert_eq!(listed["passkeys"], serde_json::json!([]));

    let create = |uv: &str| {
        serde_json::json!({
            "type": "passkey-create", "origin": origin, "rpId": "example.com",
            "challenge": challenge, "user": {"id": "YWxleA", "name": "alex"},
            "exclude": [], "userVerification": uv,
        })
    };
    // Verification required without Touch ID fails before storing anything.
    assert_error(&host.ask(create("required")), "failed");
    assert_eq!(
        passkeys(&mut host, origin, "example.com")["passkeys"],
        serde_json::json!([])
    );

    let made = host.ask(create("preferred"));
    assert_eq!(made["type"], "passkey-created", "{made}");
    assert_eq!(made["verified"], false);
    let client: serde_json::Value =
        serde_json::from_slice(&unb64(made["clientDataJSON"].as_str().unwrap())).unwrap();
    assert_eq!(
        client,
        serde_json::json!({"type": "webauthn.create", "challenge": challenge,
                           "origin": origin, "crossOrigin": false})
    );
    let data = unb64(made["authenticatorData"].as_str().unwrap());
    assert_eq!(&data[..32], sha2::Sha256::digest(b"example.com").as_slice());
    assert_eq!(data[32], 0x59, "UP, BE, BS and AT; no UV");
    assert!(unb64(made["attestationObject"].as_str().unwrap()).starts_with(b"\xa3\x63fmt\x64none"));
    let key =
        p256::ecdsa::VerifyingKey::from_public_key_der(&unb64(made["publicKey"].as_str().unwrap()))
            .unwrap();
    let listed = passkeys(&mut host, "https://example.com", "example.com");
    assert_eq!(listed["passkeys"][0]["ref"], made["ref"]);
    assert_eq!(listed["passkeys"][0]["username"], "alex");
    assert_eq!(listed["passkeys"][0]["credentialId"], made["credentialId"]);

    let get = |origin: &str, rp: &str, uv: &str| {
        serde_json::json!({
            "type": "passkey-get", "origin": origin, "rpId": rp, "ref": made["ref"],
            "challenge": challenge, "userVerification": uv,
        })
    };
    let signed = host.ask(get("https://example.com", "example.com", "discouraged"));
    assert_eq!(signed["type"], "passkey-assertion", "{signed}");
    assert_eq!(signed["userHandle"], "YWxleA");
    assert_eq!(signed["credentialId"], made["credentialId"]);
    let client = unb64(signed["clientDataJSON"].as_str().unwrap());
    let mut message = unb64(signed["authenticatorData"].as_str().unwrap());
    assert_eq!(message[32], 0x19);
    message.extend_from_slice(&sha2::Sha256::digest(&client));
    let signature =
        p256::ecdsa::Signature::from_der(&unb64(signed["signature"].as_str().unwrap())).unwrap();
    assert!(key.verify(&message, &signature).is_ok());

    // Opaque frames, other sites and public suffixes get nothing.
    for (origin, rp) in [
        ("null", "example.com"),
        ("https://evil.com", "example.com"),
        ("https://example.com", "com"),
        ("https://alice.github.io", "github.io"),
    ] {
        let reply = host.ask(serde_json::json!({
            "type": "passkey-list", "origin": origin, "rpId": rp,
        }));
        assert_error(&reply, "domain_mismatch");
        assert_error(&host.ask(get(origin, rp, "preferred")), "domain_mismatch");
    }
    assert_error(
        &host.ask(get("https://evil.com", "evil.com", "preferred")),
        "domain_mismatch",
    );
    host.close();

    // The private key never leaves the daemon.
    let show = a.run(&["show", "--reveal", "example.com"]);
    assert!(
        show.contains("example.com") && !show.contains("private-key"),
        "{show}"
    );
    assert!(
        !a.try_run(&["get", "example.com", "-f", "private-key"])
            .status
            .success()
    );
}

/// Fetches a send link like the receive page does, over localhost.
fn receive(link: &str) -> Result<deadbolt_send::Bundle, deadbolt_send::Error> {
    let ticket: deadbolt_send::SendTicket = link.trim().parse().unwrap();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let endpoint = deadbolt_send::receiver_endpoint(deadbolt_send::Network::Local)
            .await
            .unwrap();
        let bundle = deadbolt_send::receive(&endpoint, &ticket, |_| {}).await;
        endpoint.close().await;
        bundle
    })
}

fn entry(node: &deadbolt_send::Node) -> &deadbolt_send::Entry {
    match node {
        deadbolt_send::Node::Entry(entry) => entry,
        deadbolt_send::Node::Group(group) => panic!("expected an entry, got {group:?}"),
    }
}

#[test]
fn send_files_secrets_and_items() {
    use deadbolt_send::Node;
    let a = Device::new();
    a.run(&["init"]);
    new(
        &a,
        &[
            "login",
            "username=sam",
            "password=hunter22",
            "url=github.com",
        ],
    );

    // A file, a folder, stdin and an item in one send.
    std::fs::write(a.path("report.txt"), "quarterly").unwrap();
    std::fs::create_dir(a.path("keys")).unwrap();
    std::fs::write(a.path("keys/id.pub"), "ssh-ed25519 AAAA").unwrap();
    let report = a.path("report.txt");
    let keys = a.path("keys");
    let out = a.try_run_stdin(
        &[
            "send",
            report.to_str().unwrap(),
            keys.to_str().unwrap(),
            "-",
            "--item",
            "github.com",
            "--title",
            "for you",
            "--note",
            "rotate after",
            "--yes",
            "--json",
        ],
        "tok_123\n",
    );
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let link = json["link"].as_str().unwrap();
    let id = json["id"].as_str().unwrap();
    assert!(link.starts_with("https://deadbolt.pw/r#"), "{link}");
    assert!(json["expires"].as_u64().unwrap() > 0);

    let bundle = receive(link).unwrap();
    assert_eq!(bundle.title.as_deref(), Some("for you"));
    assert_eq!(bundle.note.as_deref(), Some("rotate after"));
    let [file, Node::Group(folder), stdin, Node::Group(item)] = &bundle.entries[..] else {
        panic!("unexpected bundle {bundle:?}");
    };
    let file = entry(file);
    assert_eq!(
        (file.name.as_str(), file.data.as_slice(), file.sensitive),
        ("report.txt", &b"quarterly"[..], false)
    );
    assert_eq!(folder.name.as_deref(), Some("keys"));
    assert_eq!(entry(&folder.entries[0]).name, "id.pub");
    let stdin = entry(stdin);
    assert_eq!(
        (stdin.data.as_slice(), stdin.sensitive),
        (&b"tok_123"[..], true)
    );
    assert_eq!(item.name.as_deref(), Some("github.com"));
    let password = item
        .entries
        .iter()
        .map(entry)
        .find(|e| e.name == "password")
        .unwrap();
    assert_eq!(
        (password.data.as_slice(), password.sensitive),
        (&b"hunter22"[..], true)
    );

    // Single use: the second open is refused, and the sender sees it picked up.
    assert!(matches!(receive(link), Err(deadbolt_send::Error::Used)));
    let shown = a.run(&["send", "show", id]);
    assert!(shown.contains("state\tpicked up"), "{shown}");
    assert!(shown.contains("opens\t1 of 1"), "{shown}");
    assert!(a.run(&["send", "ls"]).contains(&format!("{id}\tpicked up")));

    // One field; revoking ends a waiting send with exit code 5.
    let mut waiting = a
        .cmd(&[
            "send",
            "--item",
            "github.com",
            "--field",
            "password",
            "--wait",
            "--ttl",
            "15m",
            "--yes",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = String::new();
    BufReader::new(waiting.stdout.take().unwrap())
        .read_line(&mut first)
        .unwrap();
    let pending = a.run(&["send", "ls", "--json"]);
    let pending: Vec<serde_json::Value> = serde_json::from_str(&pending).unwrap();
    let open = pending.iter().find(|s| s["state"] == "open").unwrap();
    let open_id = open["id"].as_str().unwrap();
    assert_eq!(open["label"], "github.com password");
    assert!(a.run(&["send", "revoke", open_id]).starts_with("revoked"));
    assert_eq!(wait(&mut waiting, Duration::from_secs(30)).code(), Some(5));
    assert!(matches!(
        receive(&first),
        Err(deadbolt_send::Error::Revoked)
    ));

    assert!(a.fail(&["send", "show", "zzzz"]).contains("no send"));
}

#[test]
fn receive_opens_a_send_link_from_the_terminal() {
    let a = Device::new();
    let sent = a.try_run_stdin(
        &[
            "send",
            "-",
            "--title",
            "for you",
            "--note",
            "rotate after",
            "--yes",
            "--json",
        ],
        "tok_123\n",
    );
    assert!(sent.status.success(), "{sent:?}");
    let sent: serde_json::Value = serde_json::from_slice(&sent.stdout).unwrap();
    let link = sent["link"].as_str().unwrap();

    // Another invocation, on a device with no vault and no daemon: receiving
    // needs neither, only the link.
    let b = Device::new();
    let out = b.try_run(&["receive", link]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim_end(), "tok_123");
    assert!(stderr.contains("title\tfor you"), "{stderr}");
    assert!(stderr.contains("note\trotate after"), "{stderr}");

    // The link opened once. A second receive is refused, not retried.
    let err = b.fail(&["receive", link]);
    assert!(err.contains("this link was already used"), "{err}");
}

#[test]
fn send_resolves_inputs_strictly_and_asks_first() {
    let a = Device::new();
    let file = a.path("hello.txt");
    std::fs::write(&file, "hi").unwrap();
    let file = file.to_str().unwrap();

    // A missing path is an error, never a vault search: this device has no vault.
    let err = a.fail(&["send", "./prod.env.typo", "--yes"]);
    assert!(err.contains("./prod.env.typo: no such file"), "{err}");

    // Without --yes there's nothing to confirm on: fail rather than hang.
    let err = a.fail(&["send", file, "--json"]);
    assert!(
        err.contains("--json needs --yes (no prompt possible)"),
        "{err}"
    );
    let err = a.fail(&["send", file]);
    assert!(err.contains("pass --yes"), "{err}");
    let out = a.try_run_stdin(&["send", "-"], "tok_123\n");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("pass --yes"),
        "{out:?}"
    );
    assert!(a.run(&["send", "ls", "--json"]).trim() == "[]");

    // Vault items: exact name or ID only, with suggestions.
    a.run(&["init"]);
    let stripe = new(&a, &["login", "password=sk_live", "--name", "Stripe"]);
    new(
        &a,
        &["login", "password=sk_test", "--name", "Stripe (test)"],
    );
    new(&a, &["login", "password=one", "--name", "Twin"]);
    new(&a, &["login", "password=two", "--name", "Twin"]);
    let err = a.fail(&["send", "--item", "stripe", "--yes"]);
    assert!(
        err.contains(r#"no item named "stripe". Did you mean: "Stripe", "Stripe (test)"?"#),
        "{err}"
    );
    let err = a.fail(&["send", "--item", "Twin", "--yes"]);
    assert!(err.contains(r#"2 items are named "Twin""#), "{err}");
    let err = a.fail(&["send", "--field", "password", "--item", "Stripe", "--yes"]);
    assert!(err.contains("must follow the --item"), "{err}");

    let link = |args: &[&str]| {
        let out = a.run(&[&["send", "--yes"], args].concat());
        receive(&out).unwrap()
    };
    let bundle = link(&["--item", "Stripe", "--field", "password", file]);
    assert_eq!(entry(&bundle.entries[0]).name, "Stripe password");
    assert_eq!(entry(&bundle.entries[0]).data, b"sk_live");
    assert_eq!(entry(&bundle.entries[1]).data, b"hi");
    let bundle = link(&["--item", &stripe, "--field", "password"]);
    assert_eq!(entry(&bundle.entries[0]).data, b"sk_live");
}

#[test]
fn send_ls_show_and_revoke_manage_links() {
    let a = Device::new();
    // Bare `send` still makes a link: with no terminal, it has nothing to send.
    let err = a.fail(&["send", "--yes"]);
    assert!(err.contains("nothing to send"), "{err}");

    // A file named like a subcommand goes as a path.
    std::fs::write(a.path("ls"), "not a subcommand").unwrap();
    let out = a.output(
        a.cmd(&["send", "./ls", "--yes", "--json"])
            .current_dir(a.dir.path()),
    );
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let id = json["id"].as_str().unwrap();
    let link = json["link"].as_str().unwrap();

    let listed = a.run(&["send", "ls"]);
    assert!(
        listed.contains(&format!("{id}\topen\t0/1 opened")),
        "{listed}"
    );
    assert!(listed.trim_end().ends_with("\tls"), "{listed}");
    let shown = a.run(&["send", "show", id]);
    assert!(shown.contains("what\tls"), "{shown}");

    assert_eq!(
        a.run(&["send", "revoke", id]).trim(),
        format!("revoked {id}")
    );
    assert!(matches!(receive(link), Err(deadbolt_send::Error::Revoked)));
    assert!(a.run(&["send", "ls"]).contains(&format!("{id}\trevoked")));
    let err = a.fail(&["send", "ls", "--vault", "x"]);
    assert!(err.contains("--vault does not apply"), "{err}");
    let err = a.fail(&["sends"]);
    assert!(err.contains("unrecognized subcommand"), "{err}");
}

#[test]
fn confirm_reinstated_takes_a_vault_selector() {
    let a = Device::new();
    a.run(&["init"]);
    // The vault selector reaches the command, which then says no such device.
    let err = a.fail(&["--vault", "personal", "vault", "confirm-reinstated", "nope"]);
    assert!(!err.contains("--vault does not apply"), "{err}");
    // Vault listings take none.
    let err = a.fail(&["--vault", "personal", "vault", "ls"]);
    assert!(err.contains("--vault does not apply"), "{err}");
}

#[test]
fn recover_refuses_a_vault_selector() {
    let a = Device::new();
    let err = a.fail(&[
        "--vault",
        "personal",
        "recover",
        "id",
        "webdav",
        "--url",
        "https://example.com/vault/",
    ]);
    assert!(err.contains("--vault does not apply"), "{err}");
}

#[test]
fn a_waiting_send_reports_the_pickup() {
    let a = Device::new();
    let file = a.path("hello.txt");
    std::fs::write(&file, "hi").unwrap();
    // Sends need no vault: this device isn't even set up.
    let mut waiting = a
        .cmd(&[
            "send",
            file.to_str().unwrap(),
            "--wait",
            "--opens",
            "2",
            "--yes",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut link = String::new();
    BufReader::new(waiting.stdout.take().unwrap())
        .read_line(&mut link)
        .unwrap();
    receive(&link).unwrap();
    assert!(
        waiting.try_wait().unwrap().is_none(),
        "one of two opens left"
    );
    let bundle = receive(&link).unwrap();
    assert_eq!(entry(&bundle.entries[0]).data, b"hi");
    assert_eq!(wait(&mut waiting, Duration::from_secs(30)).code(), Some(0));
    let mut err = String::new();
    waiting
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    assert!(err.contains("picked up"), "{err}");
}

/// A release service on 127.0.0.1 for `deadbolt update`: serves whatever
/// `files` holds at each path, one request per connection.
fn release_service(
    files: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>>,
) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/release/", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            reader.read_line(&mut request).ok();
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                line.clear();
            }
            let path = request.split_whitespace().nth(1).unwrap_or("").to_string();
            let body = files.lock().unwrap().get(&path).cloned();
            let (status, body) = match body {
                Some(body) => ("200 OK", body),
                None => ("404 Not Found", b"{}".to_vec()),
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).ok();
            stream.write_all(&body).ok();
        }
    });
    base
}

#[test]
fn concurrent_updates_cannot_pass_a_pending_extension_install() {
    use sha2::Digest;
    let first = ["update", "--channel", "dev"];
    let a = Device::new();
    let ext = a.path("extension");
    let output = a.output(
        a.cmd(&[
            "browser",
            "install",
            "--browser",
            "chrome",
            "--extension-dir",
        ])
        .arg(&ext)
        .env("HOME", a.path("user")),
    );
    assert!(output.status.success());
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file("manifest.json", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(br#"{"version":"1.0","permissions":["nativeMessaging"]}"#)
        .unwrap();
    let zip = zip.finish().unwrap().into_inner();
    let sha = data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(&zip));
    let file = format!("/release/deadbolt/files/{sha}/extension.zip");
    let target = serde_json::json!({"url": file, "size": zip.len(), "sha256": sha});
    let extension = serde_json::json!({
        "schema": 1, "app": "deadbolt", "artifact": "extension", "channel": "dev",
        "sequence": 7, "published_at": "2026-10-28T00:00:00Z",
        "release": {"version": "1.0.0", "rollout_percent": 100,
            "targets": {"chromium": target}, "distributions": []}
    });
    let mut cli = extension.clone();
    cli["artifact"] = "cli".into();
    cli["release"]["version"] = env!("CARGO_PKG_VERSION").into();
    cli["release"]["targets"] = serde_json::json!({
        "macos-arm64": target, "macos-x64": target,
        "linux-arm64": target, "linux-x64": target
    });
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/release/", listener.local_addr().unwrap());
    let (pending, ready) = mpsc::channel();
    let (resume, proceed) = mpsc::channel();
    let server = std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                line.clear();
            }
            let path = request.split_whitespace().nth(1).unwrap();
            let downloading = path == file;
            let body = if downloading {
                pending.send(()).unwrap();
                proceed.recv_timeout(Duration::from_secs(15)).unwrap();
                zip.clone()
            } else if path.ends_with("/cli/dev.json") {
                cli.to_string().into_bytes()
            } else {
                assert!(path.ends_with("/extension/dev.json"), "{path}");
                extension.to_string().into_bytes()
            };
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
            if downloading {
                break;
            }
        }
    });
    let mut updating = a
        .cmd(&first)
        .env("DEADBOLT_RELEASE_URL", &base)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    ready.recv_timeout(Duration::from_secs(10)).unwrap();
    // The floor is already written, but the payload has not arrived.
    let paths = deadbolt_client::Paths::from_vars(|name| match name {
        "DEADBOLT_HOME" => Some(a.path("home").into()),
        "XDG_STATE_HOME" => Some(a.path("state").into()),
        "XDG_CONFIG_HOME" => Some(a.path("config").into()),
        _ => None,
    });
    let floors = paths.log.with_file_name("release-sequences.json");
    let before = std::fs::read(&floors).unwrap();
    let config = paths.config;
    let registered = std::fs::read(&config).unwrap();
    let contender = ["update", "--check", "--channel", "dev"];
    let mut child = a
        .cmd(&contender)
        .env("DEADBOLT_RELEASE_URL", &base)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(!wait(&mut child, Duration::from_secs(5)).success());
    let output = child.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&output.stderr).contains("another deadbolt update"));
    assert_eq!(std::fs::read(&floors).unwrap(), before);
    assert_eq!(std::fs::read(&config).unwrap(), registered);
    resume.send(()).unwrap();
    assert!(wait(&mut updating, Duration::from_secs(5)).success());
    server.join().unwrap();
    assert!(
        std::fs::read_to_string(ext.join("manifest.json"))
            .unwrap()
            .contains("1.0")
    );
    // A process finishing releases the persistent lock file for the next one.
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(paths.log.with_file_name("update.lock"))
        .unwrap();
    lock.try_lock().unwrap();
}

#[test]
fn update_replaces_a_standalone_deadbolt_only_once_it_checks_out() {
    use sha2::Digest;
    let a = Device::new();
    let bin = a.path("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let exe = bin.join("deadbolt");
    std::fs::copy(BIN, &exe).unwrap();
    let original = std::fs::read(&exe).unwrap();

    // The release: a tarball whose deadbolt is a stand-in script.
    let release = a.path("release");
    std::fs::create_dir_all(&release).unwrap();
    std::fs::write(
        release.join("deadbolt"),
        "#!/bin/sh\necho stand-in deadbolt\n",
    )
    .unwrap();
    let tarball = a.path("deadbolt.tar.gz");
    let status = Command::new("tar")
        .arg("-czf")
        .arg(&tarball)
        .arg("-C")
        .arg(&release)
        .arg("deadbolt")
        .status()
        .unwrap();
    assert!(status.success());
    let tar = std::fs::read(&tarball).unwrap();
    let sha = |bytes: &[u8]| data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(bytes));
    let os = if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    let manifest = |artifact: &str, channel: &str, version: &str, target: &str, size, sha256| {
        let mut targets = serde_json::Map::new();
        targets.insert(
            target.to_string(),
            serde_json::json!({
                "url": format!("/release/deadbolt/files/{sha256}/{artifact}.bin"),
                "size": size,
                "sha256": sha256,
            }),
        );
        serde_json::json!({
            "schema": 1, "app": "deadbolt", "artifact": artifact, "channel": channel,
            "sequence": 1, "published_at": "2026-10-28T00:00:00Z",
            "release": {
                "version": version, "rollout_percent": 100, "targets": targets,
                "distributions": [{ "kind": "direct" }], "revoked_versions": []
            }
        })
        .to_string()
        .into_bytes()
    };
    let target = format!("{os}-{arch}");
    let good = sha(&tar);
    let wrong = sha(b"something else");
    let files = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::from([
        (
            format!("/release/deadbolt/files/{good}/cli.bin"),
            tar.clone(),
        ),
        (
            format!("/release/deadbolt/files/{wrong}/cli.bin"),
            tar.clone(),
        ),
        (
            "/release/deadbolt/cli/beta.json".to_string(),
            manifest(
                "cli",
                "beta",
                "0.0.0-beta.9",
                &target,
                tar.len(),
                wrong.clone(),
            ),
        ),
        (
            "/release/deadbolt/cli/stable.json".to_string(),
            manifest(
                "cli",
                "stable",
                "9.9.9",
                &target,
                tar.len() + 1,
                good.clone(),
            ),
        ),
        (
            "/release/deadbolt/cli/dev.json".to_string(),
            manifest(
                "cli",
                "dev",
                env!("CARGO_PKG_VERSION"),
                &target,
                tar.len(),
                good.clone(),
            ),
        ),
    ])));
    let base = release_service(files.clone());
    let update = |args: &[&str]| {
        let mut cmd = a.cmd_of(&exe, args);
        cmd.env("DEADBOLT_RELEASE_URL", &base);
        a.output(&mut cmd)
    };
    let leftovers = || {
        std::fs::read_dir(&bin)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != "deadbolt")
            .collect::<Vec<_>>()
    };

    // A build from source follows no channel until told one.
    let output = update(&["update", "--check"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--channel"));

    // The running version is the channel's: nothing to do.
    let output = update(&["update", "--check", "--channel", "dev"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("up to date"));

    // A wrong SHA-256 or size leaves the old binary alone.
    for channel in ["beta", "stable"] {
        let output = update(&["update", "--channel", channel]);
        assert!(!output.status.success(), "{channel}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("SHA-256") || stderr.contains("size"),
            "{stderr}"
        );
        assert!(std::fs::read(&exe).unwrap() == original, "{channel}");
        assert!(leftovers().is_empty(), "{:?}", leftovers());
    }
    // So does a manifest pointing anywhere but the service's files.
    files.lock().unwrap().insert(
        "/release/deadbolt/cli/dev.json".to_string(),
        String::from_utf8(manifest(
            "cli",
            "dev",
            "0.0.0-dev-99",
            &target,
            tar.len(),
            good.clone(),
        ))
        .unwrap()
        .replace(
            "/release/deadbolt/files/",
            "http://198.51.100.1/release/deadbolt/files/",
        )
        .into_bytes(),
    );
    let output = update(&["update", "--channel", "dev"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("outside"));
    assert!(std::fs::read(&exe).unwrap() == original);

    // A replayed older manifest is refused unless asked for.
    let sequenced = |n: u32| {
        String::from_utf8(manifest(
            "cli",
            "dev",
            "0.0.0-dev-99",
            &target,
            tar.len(),
            good.clone(),
        ))
        .unwrap()
        .replace("\"sequence\":1", &format!("\"sequence\":{n}"))
        .into_bytes()
    };
    let serve = |n: u32| {
        files
            .lock()
            .unwrap()
            .insert("/release/deadbolt/cli/dev.json".to_string(), sequenced(n));
    };
    serve(3);
    assert_eq!(
        update(&["update", "--check", "--channel", "dev"])
            .status
            .code(),
        Some(10)
    );
    serve(2);
    let output = update(&["update", "--channel", "dev"]);
    assert!(String::from_utf8_lossy(&output.stderr).contains("--allow-rollback"));
    assert!(std::fs::read(&exe).unwrap() == original);
    let output = update(&["update", "--check", "--channel", "dev", "--allow-rollback"]);
    assert_eq!(output.status.code(), Some(10));
    serve(3);

    // On macOS the new deadbolt pins its own helper: a release without one
    // never replaces a deadbolt that has one beside it.
    if cfg!(target_os = "macos") {
        std::fs::write(bin.join("deadbolt-enclave"), "old helper").unwrap();
        let output = update(&["update", "--channel", "dev"]);
        assert!(String::from_utf8_lossy(&output.stderr).contains("deadbolt-enclave"));
        assert!(std::fs::read(&exe).unwrap() == original);
        assert_eq!(
            std::fs::read(bin.join("deadbolt-enclave")).unwrap(),
            b"old helper"
        );
        std::fs::remove_file(bin.join("deadbolt-enclave")).unwrap();
    }

    // A good release, with an unpacked extension registered beside it.
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file("manifest.json", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(br#"{"name":"Deadbolt","version":"0.0.0.99","version_name":"0.0.0-dev-99","permissions":["storage","nativeMessaging"]}"#)
        .unwrap();
    let extension = zip.finish().unwrap().into_inner();
    let ext_sha = sha(&extension);
    files.lock().unwrap().extend([
        (
            format!("/release/deadbolt/files/{ext_sha}/extension.bin"),
            extension.clone(),
        ),
        (
            "/release/deadbolt/extension/dev.json".to_string(),
            manifest(
                "extension",
                "dev",
                "0.0.0-dev-99",
                "chromium",
                extension.len(),
                ext_sha.clone(),
            ),
        ),
    ]);
    let ext = a.path("extension");
    std::fs::create_dir_all(&ext).unwrap();
    std::fs::write(ext.join("mine.txt"), "not an extension").unwrap();
    let output = a.output(
        a.cmd(&[
            "browser",
            "install",
            "--browser",
            "chrome",
            "--extension-dir",
        ])
        .arg(&ext)
        .env("HOME", a.path("user")),
    );
    assert!(
        !output.status.success(),
        "replaced a directory that isn't the extension"
    );
    std::fs::remove_file(ext.join("mine.txt")).unwrap();
    let output = a.output(
        a.cmd(&[
            "browser",
            "install",
            "--browser",
            "chrome",
            "--extension-dir",
        ])
        .arg(&ext)
        .env("HOME", a.path("user")),
    );
    assert!(output.status.success());

    // A rejected extension manifest must not poison the replay floor.
    let ext_feed = "/release/deadbolt/extension/dev.json";
    let valid = files.lock().unwrap()[ext_feed].clone();
    for (field, value) in [("artifact", "cli"), ("channel", "stable"), ("app", "other")] {
        let mut invalid: serde_json::Value = serde_json::from_slice(&valid).unwrap();
        invalid[field] = value.into();
        invalid["sequence"] = 999.into();
        files
            .lock()
            .unwrap()
            .insert(ext_feed.into(), invalid.to_string().into_bytes());
        let output = update(&["update", "--check", "--channel", "dev"]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("not a usable"));
        files.lock().unwrap().insert(ext_feed.into(), valid.clone());
        let output = update(&["update", "--check", "--channel", "dev"]);
        assert_eq!(
            output.status.code(),
            Some(10),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let output = update(&["update", "--check", "--channel", "dev"]);
    assert_eq!(output.status.code(), Some(10));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("0.0.0-dev-99 is available"), "{stdout}");
    assert!(
        stdout.contains("Browser extension 0.0.0-dev-99"),
        "{stdout}"
    );
    assert!(std::fs::read(&exe).unwrap() == original);

    let output = update(&["update", "--channel", "dev"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("reload automatically when idle"));
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        b"#!/bin/sh\necho stand-in deadbolt\n"
    );
    let ran = Command::new(&exe).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "stand-in deadbolt\n");
    assert!(leftovers().is_empty(), "{:?}", leftovers());
    assert!(
        std::fs::read_to_string(ext.join("manifest.json"))
            .unwrap()
            .contains("0.0.0-dev-99")
    );
    // It knows the files it put there, and nothing else is in the way.
    assert_eq!(
        std::fs::read_to_string(ext.join(".deadbolt-extension")).unwrap(),
        "manifest.json\n"
    );

    // This test's deadbolt (built from source, so it names the channel);
    // the copy above is the stand-in now.
    let deadbolt = |args: &[&str]| {
        let mut cmd = a.cmd(args);
        cmd.env("DEADBOLT_RELEASE_URL", &base);
        a.output(&mut cmd)
    };

    // A second directory: `update` refreshes each one registered.
    let second = a.path("extension-second");
    let output = a.output(
        a.cmd(&[
            "browser",
            "install",
            "--browser",
            "chrome",
            "--extension-dir",
        ])
        .arg(&second)
        .env("HOME", a.path("user")),
    );
    assert!(output.status.success());
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file("manifest.json", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(br#"{"name":"Deadbolt","version":"0.0.0.100","version_name":"0.0.0-dev-100","permissions":["storage","nativeMessaging"]}"#)
        .unwrap();
    let native = zip.finish().unwrap().into_inner();
    let native_sha = sha(&native);
    let mut release: serde_json::Value = serde_json::from_slice(&manifest(
        "extension",
        "dev",
        "0.0.0-dev-100",
        "chromium",
        native.len(),
        native_sha.clone(),
    ))
    .unwrap();
    release["sequence"] = 3.into();
    // This test's deadbolt is the channel's current CLI, so `update` only
    // touches the extensions.
    let current_cli = String::from_utf8(manifest(
        "cli",
        "dev",
        env!("CARGO_PKG_VERSION"),
        &target,
        tar.len(),
        good.clone(),
    ))
    .unwrap()
    .replace("\"sequence\":1", "\"sequence\":4")
    .into_bytes();
    files.lock().unwrap().extend([
        (
            format!("/release/deadbolt/files/{native_sha}/extension.bin"),
            native,
        ),
        (
            "/release/deadbolt/extension/dev.json".to_string(),
            release.to_string().into_bytes(),
        ),
        ("/release/deadbolt/cli/dev.json".to_string(), current_cli),
    ]);
    let output = deadbolt(&["update", "--channel", "dev"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        stdout.matches("Updated the browser extension").count(),
        2,
        "{stdout}"
    );
    let manifest_of =
        |dir: &std::path::Path| std::fs::read_to_string(dir.join("manifest.json")).unwrap();
    assert!(manifest_of(&ext).contains("0.0.0-dev-100"));
    assert!(manifest_of(&second).contains("0.0.0-dev-100"));

    // Unregistered, a directory is left alone by `update`.
    let output = a.output(
        a.cmd(&["browser", "uninstall", "--extension-dir"])
            .arg(&second)
            .env("HOME", a.path("user")),
    );
    assert!(output.status.success());
    let output = a.output(
        a.cmd(&["browser", "uninstall", "--extension-dir"])
            .arg(&second)
            .env("HOME", a.path("user")),
    );
    assert!(!output.status.success(), "unregistered twice");
    let output = deadbolt(&["update", "--check", "--channel", "dev"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let shown = |dir: &std::path::Path| dir.canonicalize().unwrap().display().to_string();
    assert!(stdout.contains(&shown(&ext)), "{stdout}");
    assert!(!stdout.contains(&shown(&second)), "{stdout}");
    assert!(second.join("manifest.json").exists());
}

/// The `export.data` of a `.1pux` with an identity and a card, as
/// 1Password 8 writes them.
const FORMS_1PUX: &str = r#"{"accounts": [{"attrs": {"uuid": "USERUSERUSERUSERUSERUSERUS"}, "vaults": [{
  "attrs": {"uuid": "v1v1v1v1v1v1v1v1v1v1v1v1v1", "name": "Private"},
  "items": [
    {"uuid": "ident1ident1ident1ident1id", "state": "active", "categoryUuid": "004",
     "details": {"notesPlain": "", "sections": [
       {"title": "Identification", "name": "name", "fields": [
         {"title": "first name", "id": "firstname", "value": {"string": "Alex"}},
         {"title": "initial", "id": "initial", "value": {"string": "A"}},
         {"title": "last name", "id": "lastname", "value": {"string": "Mercer"}},
         {"title": "birth date", "id": "birthdate", "value": {"date": 636249600}},
         {"title": "company", "id": "company", "value": {"string": "Anomaly"}}]},
       {"title": "Address", "name": "address", "fields": [
         {"title": "address", "id": "address", "value": {"address": {"street": "123 Main St\nApt 4", "city": "Brooklyn", "state": "NY", "zip": "11201", "country": "us"}}},
         {"title": "default phone", "id": "defphone", "value": {"phone": "+1 (718) 555-0100"}}]},
       {"title": "Internet Details", "name": "internet", "fields": [
         {"title": "email", "id": "email", "value": {"email": {"email_address": "alex@example.com"}}}]}]},
     "overview": {"title": "Home"}},
    {"uuid": "card1card1card1card1card1c", "state": "active", "categoryUuid": "002",
     "details": {"sections": [{"title": "", "name": "", "fields": [
       {"title": "cardholder name", "id": "cardholder", "value": {"string": "Alex Mercer"}},
       {"title": "type", "id": "type", "value": {"creditCardType": "visa"}},
       {"title": "number", "id": "ccnum", "value": {"creditCardNumber": "4242 4242 4242 4242"}},
       {"title": "verification number", "id": "cvv", "value": {"concealed": "737"}},
       {"title": "expiry date", "id": "expiry", "value": {"monthYear": 202808}},
       {"title": "PIN", "id": "pin", "value": {"concealed": "9876"}}]}]},
     "overview": {"title": "Visa"}}
  ]}]}]}"#;

/// Whether a string in `value` is `FORMS_1PUX`'s card number or CVV. Ids,
/// refs, pids and times are full of digits, so a substring of the whole
/// text could match by chance: only a whole value counts.
fn holds_card_values(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => s == "737" || s.contains("4242424242"),
        serde_json::Value::Array(values) => values.iter().any(holds_card_values),
        serde_json::Value::Object(map) => map.values().any(holds_card_values),
        _ => false,
    }
}

/// A `.1pux` import makes a structured identity and a card; the browser
/// host lists them without values, fills only the fields asked, and
/// Activity records the card fill but not the identity's.
#[test]
fn forms_fill_from_an_imported_identity_and_card() {
    use std::io::Write as _;

    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let file = a.path("export.1pux");
    let mut zip = zip::ZipWriter::new(std::fs::File::create(&file).unwrap());
    zip.start_file("export.data", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(FORMS_1PUX.as_bytes()).unwrap();
    zip.finish().unwrap();
    let output = a.try_run(&["import", file.to_str().unwrap()]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.starts_with("imported 2 from 1Password (logins 0, cards 1, identities 1)"),
        "{stdout}"
    );
    let show = a.run(&["show", "home"]);
    for line in [
        "given-name       Alex",
        "additional-name  A",
        "family-name      Mercer",
        "organization     Anomaly",
        "phone            +17185550100",
        "address-line1    123 Main St",
        "address-line2    Apt 4",
        "city             Brooklyn",
        "region           NY",
        "postal-code      11201",
        "country          US",
        "birthday         1990-03-01",
    ] {
        assert!(show.contains(line), "{line:?} in\n{show}");
    }

    let mut host = Host::start(&a);
    let origin = "https://shop.example.com";
    let forms = host.ask(serde_json::json!({
        "type": "forms", "origin": origin, "kinds": ["identity", "card"],
    }));
    assert_eq!(forms["type"], "forms", "{forms}");
    assert_eq!(forms["canVerify"], false, "no Touch ID here");
    let identity = &forms["identities"][0];
    assert_eq!(identity["title"], "Home");
    assert_eq!(identity["summary"], "Alex Mercer · 123 Main St, Brooklyn");
    let card = &forms["cards"][0];
    assert_eq!(
        (&card["brand"], &card["last4"], &card["expiry"]),
        (&"Visa".into(), &"4242".into(), &"2028-08".into())
    );
    assert!(!holds_card_values(&forms), "{forms}");

    let fill = |host: &mut Host, item: &serde_json::Value, fields: &[&str]| {
        host.ask(serde_json::json!({
            "type": "fill-form", "origin": origin, "ref": item["ref"], "fields": fields,
        }))
    };
    let filled = fill(
        &mut host,
        identity,
        &["given-name", "postal-code", "country"],
    );
    assert_eq!(
        filled["values"],
        serde_json::json!({"given-name": "Alex", "postal-code": "11201", "country": "US"})
    );
    let filled = fill(&mut host, card, &["number", "cvv", "expiry"]);
    assert_eq!(
        filled["values"],
        serde_json::json!({"number": "4242424242424242", "cvv": "737", "expiry": "2028-08"})
    );
    assert_eq!(filled["verified"], false, "the pick is the user's say");
    assert_error(&fill(&mut host, card, &["pin"]), "bad_request");
    // Not on a page autofill takes.
    let refused = host.ask(serde_json::json!({
        "type": "fill-form", "origin": "http://shop.example.com", "ref": card["ref"], "fields": ["number"],
    }));
    assert_error(&refused, "bad_request");
    host.close();

    let activity = a.run(&["activity", "--since", "1h", "--json"]);
    for line in activity.lines() {
        let entry: serde_json::Value = serde_json::from_str(line).unwrap();
        assert!(!holds_card_values(&entry), "{line}");
    }
    let entries: Vec<serde_json::Value> = activity
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|e: &serde_json::Value| e["command"].as_str().unwrap().starts_with("form-"))
        .collect();
    // The browser host is known by its signature (macOS); elsewhere it is
    // an unverified caller, whose every request is an entry.
    let card = entries
        .iter()
        .find(|e| e["items"][0]["title"] == format!("Visa · {origin}"))
        .expect("the card fill is an entry");
    assert_eq!(card["command"], "form-fill");
    assert_eq!(
        card["fields"],
        serde_json::json!(["cvv", "expiry", "number"])
    );
    let browser = card["caller"]["class"] == "browser-host";
    let identity = entries
        .iter()
        .any(|e| e["items"][0]["title"] == format!("Home · {origin}"));
    let looked_up = entries.iter().any(|e| e["command"] == "form-items");
    assert_eq!((identity, looked_up), (!browser, !browser), "{entries:?}");
    assert_eq!(entries.len(), if browser { 1 } else { 3 });
}

/// The browser host keeps a card and an identity typed into a page through
/// the daemon's item-new and item-set: only form fields, normalized, never a
/// security code, and an update changes only the fields it names.
#[test]
fn browser_host_saves_cards_and_identities_typed_into_a_page() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let mut host = Host::start(&a);
    let origin = "https://shop.example.com";
    let typed = serde_json::json!({
        "number": "4000 0566 5566 5556", "expiry": "09/30", "cardholder": "Ada Lovelace", "brand": "Visa",
    });
    let mut with_code = typed.clone();
    with_code["cvv"] = "737".into();
    let refused = host.ask(serde_json::json!({
        "type": "save-form", "origin": origin, "kind": "card", "fields": with_code,
    }));
    assert_error(&refused, "bad_request");
    let saved = host.ask(serde_json::json!({
        "type": "save-form", "origin": origin, "kind": "card", "fields": typed,
    }));
    assert_eq!(
        (&saved["type"], &saved["created"]),
        (&"save-form".into(), &true.into()),
        "{saved}"
    );
    let forms = host.ask(serde_json::json!({"type": "forms", "origin": origin, "kinds": ["card"]}));
    let card = &forms["cards"][0];
    assert_eq!(card["ref"], saved["ref"]);
    assert_eq!(
        (
            &card["last4"],
            &card["expiry"],
            &card["cardholder"],
            &card["brand"]
        ),
        (
            &"5556".into(),
            &"2030-09".into(),
            &"Ada Lovelace".into(),
            &"Visa".into()
        )
    );
    assert_eq!(
        card["fields"],
        serde_json::json!(["cardholder", "number", "expiry", "brand"])
    );
    // An update: only the expiry; never the number.
    let number = host.ask(serde_json::json!({
        "type": "save-form", "origin": origin, "kind": "card", "ref": saved["ref"],
        "fields": {"number": "4242424242424242"},
    }));
    assert_error(&number, "bad_request");
    let updated = host.ask(serde_json::json!({
        "type": "save-form", "origin": origin, "kind": "card", "ref": saved["ref"],
        "fields": {"expiry": "2031-01"},
    }));
    assert_eq!(
        (&updated["ref"], &updated["created"]),
        (&saved["ref"], &false.into()),
        "{updated}"
    );
    // Only an identity or card forms lists, of the kind named.
    let wrong = host.ask(serde_json::json!({
        "type": "save-form", "origin": origin, "kind": "identity", "ref": saved["ref"],
        "fields": {"given-name": "Ada"},
    }));
    assert_error(&wrong, "not_found");
    let identity = host.ask(serde_json::json!({
        "type": "save-form", "origin": origin, "kind": "identity", "fields": {
            "given-name": "Ada", "family-name": "Lovelace", "address-line1": "1 Main St",
            "city": "Springfield", "postal-code": "12345", "country": "us", "phone": "+1 415 555 0100",
        },
    }));
    assert_eq!(identity["created"], true, "{identity}");
    host.close();

    // `show` lists each field as its name and value.
    let field = |show: &str, name: &str| {
        show.lines().find_map(|l| {
            l.strip_prefix(name)
                .filter(|v| v.starts_with(' '))
                .map(|v| v.trim().to_string())
        })
    };
    let card = a.run(&["show", "5556"]);
    assert_eq!(field(&card, "expiry").as_deref(), Some("2031-01"), "{card}");
    assert_eq!(field(&card, "cvv"), None, "{card}");
    let id = identity["ref"].as_str().unwrap().split_once(':').unwrap().1;
    let home = a.run(&["show", id]);
    for (name, value) in [
        ("country", "US"),
        ("phone", "+14155550100"),
        ("postal-code", "12345"),
    ] {
        assert_eq!(field(&home, name).as_deref(), Some(value), "{home}");
    }
    let activity = a.run(&["activity", "--since", "1h", "--json"]);
    assert!(
        !activity.contains("4000056655665556") && !activity.contains("\"737\""),
        "{activity}"
    );
}

/// Every item type: its fields checked by its schema, `get` printing the
/// field it's for, `ls` naming it.
#[test]
fn item_types() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let cases: [(&[&str], &str, &str); 12] = [
        (
            &[
                "api",
                "credential=sk_test_1",
                "username=deploy-bot",
                "type=bearer",
                "--name",
                "Stripe",
            ],
            "sk_test_1",
            "Stripe\tdeploy-bot",
        ),
        (
            &[
                "database",
                "type=postgres",
                "host=db.example",
                "port=5432",
                "database=app",
                "username=app",
                "password=pg-pw",
            ],
            "pg-pw",
            "app on db.example\tapp",
        ),
        (
            &[
                "server",
                "url=box.example",
                "username=root",
                "password=root-pw",
            ],
            "root-pw",
            "box.example\troot",
        ),
        (
            &["wifi", "ssid=Home", "password=wifi-pw", "security=WPA2"],
            "wifi-pw",
            "Home\tWPA2",
        ),
        (
            &[
                "license",
                "product=Editor",
                "license-key=KEY-1",
                "licensed-to=Sam",
            ],
            "KEY-1",
            "Editor\tSam",
        ),
        (
            &[
                "bank",
                "bank=Example Bank",
                "account-number=12345678",
                "account-holder=Sam",
            ],
            "12345678",
            "Example Bank\tSam",
        ),
        (
            &[
                "passport",
                "full-name=Sam Rivera",
                "number=X123",
                "issuing-country=United States",
            ],
            "X123",
            "Sam Rivera\tUnited States",
        ),
        (
            &[
                "driver-license",
                "number=D123",
                "state=IL",
                "expires=06/30",
                "--name",
                "Driving",
            ],
            "D123",
            "Driving\tIL",
        ),
        (
            &[
                "membership",
                "organization=Gym Co",
                "member-id=M-7",
                "phone=+1 555 0100",
            ],
            "M-7",
            "Gym Co",
        ),
        (
            &[
                "crypto",
                "recovery-phrase=abandon ability able",
                "address=bc1qxy",
            ],
            "abandon ability able",
            "crypto wallet\tbc1qxy",
        ),
        (
            &[
                "id-document",
                "type=SSN",
                "number=078-05-1120",
                "full-name=Alex",
            ],
            "078-05-1120",
            "Alex\tSSN",
        ),
        (
            &["note", "notes=alarm 4417", "--name", "Codes"],
            "alarm 4417",
            "Codes",
        ),
    ];
    for (args, primary, listed) in cases {
        let id = new(&a, args);
        assert_eq!(a.run(&["get", &id]), format!("{primary}\n"), "{args:?}");
        let ls = a.run(&["ls", "--type", args[0]]);
        let row = ls
            .lines()
            .map(|l| l.split_once('\t').unwrap().1)
            .collect::<Vec<_>>();
        assert_eq!(row, [listed], "{args:?}");
    }
    // Inputs are normalized and checked against each type's schema.
    let show = a.run(&["show", "driving"]);
    assert!(show.contains("expires  2030-06\n"), "{show}");
    assert!(a.run(&["show", "gym"]).contains("+15550100"));
    assert!(a.run(&["show", "box"]).contains("https://box.example"));
    assert_eq!(a.run(&["get", "home", "-f", "ssid"]), "Home\n");
    // Lookup searches the plain identifying fields, never secrets.
    assert_eq!(a.run(&["get", "deploy-bot"]), "sk_test_1\n");
    assert!(a.fail(&["get", "alarm"]).contains("no item matches"));
    for (args, err) in [
        (
            &["new", "api", "username=x"][..],
            "missing required field credential",
        ),
        (
            &["new", "database", "port=postgres"][..],
            "invalid value for port",
        ),
        (
            &["new", "api", "credential=x", "expires=2027-02-30"][..],
            "not a date",
        ),
        (
            &["new", "passport", "number:text=X1"][..],
            "field number must be of type secret",
        ),
    ] {
        let out = a.fail(args);
        assert!(out.contains(err), "{args:?}: {out}");
    }
    // Secrets stay masked in show.
    let show = a.run(&["show", "stripe"]);
    assert!(
        !show.contains("sk_test_1") && show.contains("credential"),
        "{show}"
    );
}

/// Documents and attachments: a file field takes a path, `get` writes the
/// file, files over 10 MiB are refused, and one at the cap travels to
/// another device in one entry.
#[test]
fn documents_and_attachments() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let scan = a.path("scan.pdf");
    std::fs::write(&scan, b"%PDF-1.7 scan").unwrap();
    let scan = scan.to_str().unwrap();
    new(
        &a,
        &[
            "document",
            &format!("file={scan}"),
            "--name",
            "Passport scan",
        ],
    );
    let ls = a.run(&["ls", "--type", "document"]);
    assert!(ls.ends_with("\tPassport scan\t13 bytes\n"), "{ls}");
    let show = a.run(&["show", "passport"]);
    assert!(show.contains("file   scan.pdf\n"), "{show}");
    assert!(!show.contains("JVBER"), "{show}");
    // To a file (0600), or to stdout when it isn't a terminal.
    let out = a.path("out.pdf");
    a.run(&["get", "passport", "-o", out.to_str().unwrap()]);
    assert_eq!(std::fs::read(&out).unwrap(), b"%PDF-1.7 scan");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    #[cfg(windows)]
    assert!(deadbolt_os::fs::has_protected_private_dacl(&out).unwrap());
    let piped = a.try_run(&["get", "passport"]);
    assert!(piped.status.success());
    assert_eq!(piped.stdout, b"%PDF-1.7 scan");
    // Searchable by its file name.
    assert_eq!(a.try_run(&["get", "scan.pdf"]).stdout, b"%PDF-1.7 scan");

    // A file on any item: `name:file=PATH`, or a file field its type knows.
    new(&a, &["login", "url=github.com", "password=pw"]);
    let codes = a.path("codes.txt");
    std::fs::write(&codes, b"1111 2222").unwrap();
    a.run(&[
        "set",
        "github",
        &format!("recovery:file={}", codes.display()),
    ]);
    assert_eq!(
        a.try_run(&["get", "github", "-f", "recovery"]).stdout,
        b"1111 2222"
    );
    assert_eq!(a.run(&["get", "github"]), "pw\n");
    a.run(&["set", "passport", &format!("file={}", codes.display())]);
    assert_eq!(a.try_run(&["get", "passport"]).stdout, b"1111 2222");
    assert!(a.run(&["show", "passport"]).contains("file   codes.txt\n"));
    let err = a.fail(&["get", "github", "-o", out.to_str().unwrap()]);
    assert!(err.contains("--output is for file fields"), "{err}");

    // References: a file goes only into a file inject writes, decoded, as
    // the template's one reference.
    let template = a.path("file.tpl");
    std::fs::write(&template, "{{ deadbolt://personal/Passport scan/file }}\n").unwrap();
    let injected = a.path("injected.txt");
    let (tpl, inj) = (template.to_str().unwrap(), injected.to_str().unwrap());
    a.run(&["inject", "-i", tpl, "-o", inj]);
    assert_eq!(std::fs::read(&injected).unwrap(), b"1111 2222");
    std::fs::write(
        &template,
        "codes: {{ deadbolt://personal/Passport scan/file }}\n",
    )
    .unwrap();
    let err = a.fail(&["inject", "-i", tpl, "-o", inj, "--force"]);
    assert!(
        err.contains("is a file") && err.contains("one reference"),
        "{err}"
    );
    let err = a.fail(&["read", "deadbolt://personal/Passport scan/file"]);
    assert!(
        err.contains("is a file") && err.contains("inject -o"),
        "{err}"
    );
    let err = a.fail(&[
        "run",
        "--env",
        "CODES=deadbolt://personal/Passport scan/file",
        "--",
        "true",
    ]);
    assert!(
        err.contains("is a file") && err.contains("environment"),
        "{err}"
    );

    // The size cap: 10 MiB.
    let big = a.path("big.bin");
    let file = std::fs::File::create(&big).unwrap();
    file.set_len(10 * 1024 * 1024 + 1).unwrap();
    let err = a.fail(&["new", "document", &format!("file={}", big.display())]);
    assert!(err.contains("larger than 10 MiB"), "{err}");
    file.set_len(10 * 1024 * 1024).unwrap();
    std::fs::write(&big, vec![0xa5; 10 * 1024 * 1024]).unwrap();
    new(
        &a,
        &[
            "document",
            &format!("file={}", big.display()),
            "--name",
            "Big",
        ],
    );

    // It syncs: one entry carries it whole.
    let b = Device::new();
    pair(&a, &b, "beta", None);
    eventually("b to receive the big document", || {
        b.run(&["sync"]);
        b.run(&["ls", "--type", "document"]).contains("\tBig\t")
    });
    let got = b.try_run(&["get", "big"]);
    assert!(got.status.success());
    assert_eq!(got.stdout.len(), 10 * 1024 * 1024);
    assert!(got.stdout.iter().all(|b| *b == 0xa5));
}

/// A .1pux with a document and an attachment: the client reads the files
/// export.data names, and the daemon maps every category to its type.
#[test]
fn import_1pux_with_files() {
    use zip::write::SimpleFileOptions;
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let data = r#"{"accounts": [{"attrs": {"uuid": "USER"}, "vaults": [{"attrs": {"uuid": "v1", "avatar": "v1.png"}, "items": [
      {"uuid": "i1", "categoryUuid": "001", "overview": {"title": "Site", "url": "https://site.example"},
       "details": {"loginFields": [{"value": "site-pw-1", "fieldType": "P", "designation": "password"}],
         "sections": [{"fields": [{"title": "", "id": "f", "value": {"file": {"fileName": "codes.txt", "documentId": "docA"}}}]}]}},
      {"uuid": "i2", "categoryUuid": "006", "overview": {"title": "Scan"},
       "details": {"documentAttributes": {"fileName": "scan.pdf", "documentId": "docB"}}},
      {"uuid": "i3", "categoryUuid": "112", "overview": {"title": "Stripe"},
       "details": {"sections": [{"fields": [{"id": "credential", "value": {"concealed": "sk-live-2"}}]}]}},
      {"uuid": "i4", "categoryUuid": "109", "overview": {"title": "Home"},
       "details": {"sections": [{"fields": [{"id": "network_name", "value": {"string": "Home"}},
         {"id": "wireless_password", "value": {"concealed": "wifi-pw-3"}}]}]}},
      {"uuid": "i5", "categoryUuid": "102", "overview": {"title": "DB"},
       "details": {"sections": [{"fields": [{"id": "password", "value": {"concealed": "db-pw-4"}}]}]}}
    ]}]}]}"#;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes) in [
        ("export.data", data.as_bytes()),
        ("files/docA__codes.txt", b"1111 2222".as_slice()),
        ("files/docB__scan.pdf", b"%PDF".as_slice()),
        ("files/v1.png", b"avatar".as_slice()),
    ] {
        zip.start_file(name, SimpleFileOptions::default()).unwrap();
        zip.write_all(bytes).unwrap();
    }
    let file = a.path("export.1pux");
    std::fs::write(&file, zip.finish().unwrap().into_inner()).unwrap();
    let output = a.try_run(&["import", file.to_str().unwrap()]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        stdout,
        "imported 5 from 1Password (logins 1, cards 0, API credentials 1, databases 1, Wi-Fi networks 1, documents 1)\n"
    );
    for secret in ["site-pw-1", "sk-live-2", "wifi-pw-3", "db-pw-4", "1111"] {
        assert!(!stdout.contains(secret));
    }
    assert_eq!(a.run(&["get", "stripe"]), "sk-live-2\n");
    assert_eq!(a.run(&["get", "home"]), "wifi-pw-3\n");
    assert_eq!(a.run(&["get", "db"]), "db-pw-4\n");
    assert_eq!(a.try_run(&["get", "scan"]).stdout, b"%PDF");
    assert_eq!(
        a.try_run(&["get", "site", "-f", "codes"]).stdout,
        b"1111 2222"
    );
    // Importing again changes nothing.
    let again = a.run(&["import", file.to_str().unwrap()]);
    assert!(
        again.contains("imported 0") && again.contains("skipped 5 duplicates"),
        "{again}"
    );
}

#[test]
fn favorites_and_tags() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "--name",
            "Alpha",
            "username=personal",
            "password=pw-a",
            "-t",
            "personal",
        ],
    );
    new(
        &a,
        &[
            "login",
            "--name",
            "Zeta",
            "username=ops",
            "password=pw-z",
            "--favorite",
            "-t",
            "Work/AWS",
            "-t",
            "Tax 2026",
        ],
    );

    // Favorites rank first in `ls` and `items`.
    let ls = a.run(&["items"]);
    let labels: Vec<&str> = ls.lines().map(|l| l.split('\t').nth(1).unwrap()).collect();
    assert_eq!(labels, ["Zeta", "Alpha"]);

    // Hierarchical tag queries and `deadbolt tags` counts.
    assert_eq!(
        a.run(&["tags"]),
        "personal\t1\nTax 2026\t1\nWork\t1\nWork/AWS\t1\n"
    );
    assert!(a.run(&["ls", "#work"]).contains("\tZeta\tops\n"));
    assert!(!a.run(&["ls", "#work"]).contains("Alpha"));
    assert!(a.run(&["ls", "#tax-2026"]).contains("\tZeta\tops\n"));
    assert!(a.run(&["ls", "is:favorite"]).contains("\tZeta\tops\n"));

    // Updating favorite and tags in place, and syncing to a paired device.
    let b = Device::new();
    pair(&a, &b, "beta", None);
    a.run(&[
        "set",
        "zeta",
        "--no-favorite",
        "--tag",
        "prod",
        "--untag",
        "work/aws",
    ]);
    a.run(&["set", "alpha", "--favorite"]);
    eventually("b to converge on favorite and tags", || {
        b.run(&["sync"]);
        let items = b.run(&["items"]);
        let names: Vec<&str> = items.lines().filter_map(|l| l.split('\t').nth(1)).collect();
        names == ["Alpha", "Zeta"] && b.run(&["tags"]) == "personal\t1\nprod\t1\nTax 2026\t1\n"
    });
}

#[test]
fn ssh_key_items() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);

    // `new ssh` without a private key generates an Ed25519 one.
    new(&a, &["ssh", "--name", "GitHub", "comment=alice@github"]);
    let public = a.run(&["get", "github"]);
    assert!(
        public.starts_with("ssh-ed25519 ") && public.ends_with(" alice@github\n"),
        "{public}"
    );
    let private = a.run(&["get", "github", "-f", "private-key"]);
    assert!(
        private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"),
        "{private}"
    );
    let fingerprint = a.run(&["get", "github", "-f", "fingerprint"]);
    assert!(fingerprint.starts_with("SHA256:"), "{fingerprint}");

    // A pasted private key gets its public key and fingerprint derived.
    new(
        &a,
        &[
            "ssh",
            "--name",
            "Copy",
            &format!("private-key={}", private.trim_end()),
        ],
    );
    assert_eq!(a.run(&["get", "copy"]), public);
    assert_eq!(a.run(&["get", "copy", "-f", "fingerprint"]), fingerprint);
}
#[path = "cli/broker.rs"]
mod broker;
#[path = "cli/browser_fill.rs"]
mod browser_fill;
#[path = "cli/enroll.rs"]
mod enroll;
#[path = "cli/health.rs"]
mod health;
#[path = "cli/lifecycle.rs"]
mod lifecycle;
#[path = "cli/mcp.rs"]
mod mcp;
// DELETABLE(v1-migrate): remove once existing v1 users have migrated to v2.
#[cfg(feature = "v1-migrate")]
#[path = "cli/migrate_v1.rs"]
mod migrate_v1;
#[path = "cli/recovery.rs"]
mod recovery;
#[path = "cli/shared_sites.rs"]
mod shared_sites;
#[path = "cli/taint.rs"]
mod taint;
#[path = "cli/updates.rs"]
#[cfg(unix)]
mod updates;
