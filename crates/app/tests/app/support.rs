//! A real daemon in a temporary home for the app's tests, and running the
//! headless runtime until something shows.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use deadbolt_app::model::App;
use deadbolt_client::{Launch, Paths};
use rune::{Key, KeyEvent, Mods, Runtime};

pub const PASSPHRASE: &str = "correct horse";

pub use crate::deadbolt::deadbolt;

pub struct Device {
    _dir: tempfile::TempDir,
    bin: PathBuf,
    vars: HashMap<&'static str, OsString>,
}

impl Device {
    pub fn new() -> Device {
        let dir = tempfile::Builder::new().prefix("db").tempdir().unwrap();
        let path = |name: &str| dir.path().join(name).into_os_string();
        let vars = HashMap::from([
            ("DEADBOLT_HOME", path("home")),
            ("XDG_RUNTIME_DIR", path("run")),
            ("XDG_STATE_HOME", path("state")),
            ("XDG_CONFIG_HOME", path("config")),
            ("DEADBOLT_NET", "local".into()),
            ("DEADBOLT_KDF", "fast".into()),
        ]);
        Device {
            _dir: dir,
            bin: deadbolt(),
            vars,
        }
    }

    /// Sets `name` for this device's CLI and daemon.
    pub fn with_var(mut self, name: &'static str, value: &str) -> Device {
        self.vars.insert(name, value.into());
        self
    }

    /// Runs `deadbolt devices add` in the background: the code it shows,
    /// and the process, which ends once a device joined with it.
    pub fn add_code(&self) -> (std::process::Child, String) {
        use std::io::BufRead;
        let mut child = Command::new(&self.bin)
            .args(["devices", "add"])
            .envs(&self.vars)
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
        let code = lines
            .find_map(|line| line.ok()?.strip_prefix("Code: ").map(str::to_owned))
            .expect("deadbolt devices add shows a code");
        // Read the rest, so its last line doesn't meet a closed pipe.
        std::thread::spawn(move || lines.for_each(drop));
        (child, code)
    }

    pub fn run(&self, args: &[&str]) {
        let status = Command::new(&self.bin)
            .args(args)
            .envs(&self.vars)
            .env("DEADBOLT_PASSPHRASE", PASSPHRASE)
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "deadbolt {args:?} failed");
    }

    pub fn output(&self, args: &[&str]) -> String {
        let out = Command::new(&self.bin)
            .args(args)
            .envs(&self.vars)
            .env("DEADBOLT_PASSPHRASE", PASSPHRASE)
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "deadbolt {args:?} failed");
        String::from_utf8(out.stdout).unwrap()
    }

    /// How the app starts this device's daemon: a script that runs `deadbolt`
    /// with the device's environment, as the app's own would have. The app
    /// checks the daemon is that `deadbolt` before sending a passphrase, as
    /// `daemon::launch` has it do for the bundle's own.
    pub fn launch(&self) -> Launch {
        let bin = std::fs::canonicalize(&self.bin).unwrap();
        deadbolt_client::set_daemon_check(Box::new(move |socket| {
            deadbolt_client::peer::check(&socket, &bin).map(drop)
        }));
        #[cfg(unix)]
        {
            let script = self._dir.path().join("deadbolt");
            let mut body = String::from("#!/bin/sh\nexec env");
            for (name, value) in &self.vars {
                body.push_str(&format!(" {name}='{}'", value.to_string_lossy()));
            }
            body.push_str(&format!(" '{}' \"$@\"\n", self.bin.display()));
            std::fs::write(&script, body).unwrap();
            std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .unwrap();
            Launch { program: script }
        }
        #[cfg(windows)]
        {
            let script = self._dir.path().join("deadbolt.cmd");
            let mut body = String::from("@echo off\r\n");
            for (name, value) in &self.vars {
                body.push_str(&format!("set \"{name}={}\"\r\n", value.to_string_lossy()));
            }
            body.push_str(&format!("\"{}\" %*\r\n", self.bin.display()));
            std::fs::write(&script, body).unwrap();
            Launch { program: script }
        }
    }

    /// Writes `text` to a file named `name` in the device's temporary dir.
    pub fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self._dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    pub fn paths(&self) -> Paths {
        Paths::from_vars(|name| {
            self.vars
                .get(name)
                .cloned()
                .or_else(|| std::env::var_os(name))
        })
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        Command::new(&self.bin)
            .args(["debug", "daemon", "stop"])
            .envs(&self.vars)
            .stdout(Stdio::null())
            .status()
            .ok();
    }
}

pub fn key(key: Key) -> KeyEvent {
    KeyEvent {
        key,
        mods: Mods::default(),
    }
}

/// Runs frames until `done` holds, the way a window would between wake-ups.
pub fn until(rt: &mut Runtime<App>, what: &str, done: impl Fn(&App) -> bool) {
    let start = Instant::now();
    while !done(&rt.state) {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out waiting for {what}; screen {:?}",
            rt.state.screen
        );
        rt.frame(1.0 / 60.0);
        std::thread::sleep(Duration::from_millis(5));
    }
    rt.frame(1.0 / 60.0);
}

pub fn shows(rt: &Runtime<App>, s: &str) -> bool {
    rt.elements().iter().any(|e| e.text.as_deref() == Some(s))
}
