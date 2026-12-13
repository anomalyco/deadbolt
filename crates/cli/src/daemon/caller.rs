//! Who is asking (`docs/design.md`, "Callers"): each connection's peer as
//! the kernel names it, its code signature (macOS) or executable (Linux), and
//! the class that rests on them, for Activity and the app's, the browser
//! host's and macOS AutoFill's own commands. Any other process running as
//! this user is a caller, with what a person in a terminal gets.

#[cfg(any(all(test, unix), target_os = "macos"))]
use std::collections::HashMap;
use std::io;
use std::path::Path;
#[cfg(any(test, target_os = "macos", windows))]
use std::path::PathBuf;
#[cfg(any(all(test, unix), target_os = "macos"))]
use std::sync::Mutex;
#[cfg(target_os = "macos")]
use std::sync::OnceLock;

#[cfg(unix)]
use deadbolt_client::peer::CodeSignature;
#[cfg(unix)]
use deadbolt_client::peer::{APP_ID, AUTOFILL_ID, DAEMON_ID};
use deadbolt_client::peer::{Peer, Process};
use tracing::warn;

#[cfg(any(all(test, unix), target_os = "macos"))]
use crate::lock;
use crate::protocol::{Ancestor, CallerClass, CallerInfo, Check, Signature};

const SHELLS: [&str; 13] = [
    "zsh",
    "bash",
    "fish",
    "sh",
    "dash",
    "nu",
    "tcsh",
    "cmd",
    "cmd.exe",
    "pwsh",
    "pwsh.exe",
    "powershell",
    "powershell.exe",
];

/// The daemon's own binary and its bundle's app and AutoFill extension, which
/// peers are compared to.
pub struct Callers {
    #[cfg(any(target_os = "macos", windows))]
    exe: Option<PathBuf>,
    #[cfg(any(target_os = "macos", windows))]
    app: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    autofill: Option<PathBuf>,
    /// Their signatures, read with the first peer.
    #[cfg(target_os = "macos")]
    own: OnceLock<Own>,
    /// Original process facts, never request claims. An exec changes the
    /// audit token. An exit invalidates the entry even on inherited sockets.
    #[cfg(target_os = "macos")]
    live: Mutex<LivePeers<256>>,
    #[cfg(test)]
    #[cfg(unix)]
    fixtures: Mutex<HashMap<Peer, CallerInfo>>,
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct LivePeers<const LIMIT: usize> {
    entries: HashMap<[u32; 8], CallerInfo>,
    probe: usize,
}

#[cfg(target_os = "macos")]
impl<const LIMIT: usize> LivePeers<LIMIT> {
    fn remember(&mut self, token: [u32; 8], info: CallerInfo) -> CallerInfo {
        if let Some(first) = self.entries.get(&token) {
            return first.clone();
        }
        if self.entries.len() >= LIMIT {
            // Bound cleanup to one liveness check per miss, not 256 while
            // holding the cache lock. A recycled pid isn't the old token.
            if let Some(old) = self.entries.keys().nth(self.probe).copied() {
                self.probe = (self.probe + 1) % LIMIT;
                if !deadbolt_client::peer::live_token(&old) {
                    self.entries.remove(&old);
                }
            }
        }
        if self.entries.len() < LIMIT {
            self.entries.insert(token, info.clone());
        }
        info
    }
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct Own {
    exe: Option<CodeSignature>,
    app: Option<CodeSignature>,
    autofill: Option<CodeSignature>,
}

/// One of Deadbolt's own binaries: where it is (canonical) and its
/// signature on disk.
#[cfg(unix)]
#[cfg_attr(
    not(any(test, target_os = "macos")),
    allow(dead_code, reason = "only macOS can verify a peer's code")
)]
#[derive(Clone, Copy)]
pub struct Known<'a> {
    pub path: &'a Path,
    pub file: Option<&'a CodeSignature>,
}

/// What a peer's class rests on.
#[cfg(unix)]
#[cfg_attr(
    not(any(test, target_os = "macos")),
    allow(dead_code, reason = "only macOS can verify a peer's code")
)]
pub enum Evidence<'a> {
    /// The running code's signature, the daemon's own binary, the app's and
    /// the macOS AutoFill extension's, and the Apple team that signed this
    /// build (`None` when ad-hoc).
    Signature {
        code: &'a CodeSignature,
        exe: Option<Known<'a>>,
        app: Option<Known<'a>>,
        autofill: Option<Known<'a>>,
        team: Option<&'a str>,
    },
    /// Nothing verified: on Linux, `/proc` names a peer's executable, but a
    /// process can swap what it runs before the daemon looks.
    #[cfg_attr(
        all(target_os = "macos", not(test)),
        expect(dead_code, reason = "a live macOS peer always has its code read")
    )]
    None,
}

impl Callers {
    pub fn new() -> Self {
        #[cfg(any(target_os = "macos", windows))]
        let exe = crate::caller::own_exe().ok();
        Callers {
            #[cfg(target_os = "macos")]
            app: exe.as_deref().and_then(app_beside),
            #[cfg(windows)]
            app: exe.as_deref().and_then(windows_app_beside),
            #[cfg(target_os = "macos")]
            autofill: exe.as_deref().and_then(autofill_beside),
            #[cfg(any(target_os = "macos", windows))]
            exe,
            #[cfg(target_os = "macos")]
            own: OnceLock::new(),
            #[cfg(target_os = "macos")]
            live: Mutex::default(),
            #[cfg(test)]
            #[cfg(unix)]
            fixtures: Mutex::default(),
        }
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub fn cache_for_test(&self, peer: Peer, info: CallerInfo) {
        lock(&self.fixtures).insert(peer, info);
    }

    /// How the daemon sees `peer`. Blocking: on macOS it asks
    /// Security.framework about the connecting audit token, and the kernel
    /// about its process and parents.
    pub fn identify(&self, peer: io::Result<Peer>) -> CallerInfo {
        match peer {
            Ok(peer) => self.lookup(peer),
            Err(error) => {
                warn!("reading a peer's credentials: {error}");
                unverified(None, "unknown process")
            }
        }
    }

    fn lookup(&self, peer: Peer) -> CallerInfo {
        #[cfg(test)]
        #[cfg(unix)]
        if let Some(info) = lock(&self.fixtures).get(&peer) {
            return info.clone();
        }
        #[cfg(target_os = "macos")]
        if let Some(token) = peer.token {
            let cached = lock(&self.live).entries.get(&token).cloned();
            if let Some(info) = cached {
                return if deadbolt_client::peer::live_token(&token) {
                    info
                } else {
                    unverified(Some(peer), "process is no longer identifiable")
                };
            }
            let info = self.read(peer);
            if !info.identified {
                return info;
            }
            return lock(&self.live).remember(token, info);
        }
        self.read(peer)
    }

    #[cfg(target_os = "macos")]
    fn read(&self, peer: Peer) -> CallerInfo {
        use deadbolt_client::peer::macos;
        let Some(found) = peer.token.and_then(macos::identify) else {
            return unverified(Some(peer), "exited process");
        };
        let own = self.own.get_or_init(|| {
            let file = |path: &Option<PathBuf>| path.as_deref().and_then(macos::file_signature);
            Own {
                exe: file(&self.exe),
                app: file(&self.app),
                autofill: file(&self.autofill),
            }
        });
        fn known<'a>(
            path: &'a Option<PathBuf>,
            file: &'a Option<CodeSignature>,
        ) -> Option<Known<'a>> {
            path.as_deref().map(|path| Known {
                path,
                file: file.as_ref(),
            })
        }
        let evidence = Evidence::Signature {
            code: &found.code,
            exe: known(&self.exe, &own.exe),
            app: known(&self.app, &own.app),
            autofill: known(&self.autofill, &own.autofill),
            team: deadbolt_client::peer::team(),
        };
        info(peer, &evidence, found.process)
    }

    /// Labels only, from `/proc`: never the app or the browser host, so
    /// nothing a Linux peer does is taken on its word.
    #[cfg(target_os = "linux")]
    fn read(&self, peer: Peer) -> CallerInfo {
        from_proc(peer, deadbolt_client::peer::linux::process(peer))
    }

    #[cfg(windows)]
    fn read(&self, peer: Peer) -> CallerInfo {
        let Some(found) = deadbolt_client::peer::windows::identify(peer) else {
            return unverified(Some(peer), "exited process");
        };
        from_windows(
            peer,
            found,
            self.exe.as_deref(),
            self.app.as_deref(),
            !deadbolt_client::peer::win_signer_pins().is_empty(),
        )
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    fn read(&self, peer: Peer) -> CallerInfo {
        unverified(Some(peer), "unverified process")
    }
}

/// The app of the daemon's own bundle, `Deadbolt.app/Contents/MacOS/Deadbolt`
/// for its `Contents/Helpers/deadbolt`, symlinks resolved. Outside a bundle
/// there is none: `deadbolt-ui` there has no app identity to check, so it's
/// a caller like the CLI.
#[cfg(any(all(test, unix), target_os = "macos"))]
fn app_beside(exe: &Path) -> Option<PathBuf> {
    let dir = exe.parent()?;
    let contents = dir.parent()?;
    if dir.file_name()? != "Helpers" || contents.file_name()? != "Contents" {
        return None;
    }
    let app = contents.join("MacOS/Deadbolt");
    Some(app.canonicalize().unwrap_or(app))
}

/// The AutoFill extension of the daemon's own bundle,
/// `Deadbolt.app/Contents/PlugIns/DeadboltAutoFill.appex/Contents/MacOS/DeadboltAutoFill`
/// for its `Contents/Helpers/deadbolt`, symlinks resolved.
#[cfg(any(all(test, unix), target_os = "macos"))]
fn autofill_beside(exe: &Path) -> Option<PathBuf> {
    let dir = exe.parent()?;
    let contents = dir.parent()?;
    if dir.file_name()? != "Helpers" || contents.file_name()? != "Contents" {
        return None;
    }
    let ext = contents.join("PlugIns/DeadboltAutoFill.appex/Contents/MacOS/DeadboltAutoFill");
    Some(ext.canonicalize().unwrap_or(ext))
}

#[cfg(windows)]
fn windows_app_beside(exe: &Path) -> Option<PathBuf> {
    let app = exe.parent()?.join("deadbolt-ui.exe");
    Some(app.canonicalize().unwrap_or(app))
}

/// Whether `arg` is Chromium's Windows `--parent-window=<digits>` flag.
pub(crate) fn is_parent_window_arg(arg: &str) -> bool {
    arg.strip_prefix("--parent-window=")
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `args` run `deadbolt browser-host`, as a browser does (including
/// Windows Chromium's 3-arg `[exe, "chrome-extension://<id>/", "--parent-window=<digits>"]`).
fn browser_host_args(args: &[String]) -> bool {
    match args {
        [_, mode, ..] if mode == "browser-host" => true,
        [_, origin] => origin.starts_with("chrome-extension://"),
        [_, origin, parent] => {
            origin.starts_with("chrome-extension://") && is_parent_window_arg(parent)
        }
        _ => false,
    }
}

fn path_basename(raw: &str) -> &str {
    raw.rsplit(['/', '\\']).next().unwrap_or(raw)
}

fn windows_browser_name(raw_path: &str) -> Option<&'static str> {
    match path_basename(raw_path).to_ascii_lowercase().as_str() {
        "chrome.exe" => Some("Google Chrome"),
        "msedge.exe" => Some("Microsoft Edge"),
        "brave.exe" => Some("Brave"),
        "arc.exe" => Some("Arc"),
        "helium.exe" => Some("Helium"),
        "chromium.exe" => Some("Chromium"),
        _ => None,
    }
}

/// Native hosts run under one of the browsers `browser install` supports
/// (or Chrome for Testing). Match the kernel's executable path, not an
/// ancestor's display name. This is a hint, not browser pairing.
fn browser_ancestor(parent: &Ancestor) -> bool {
    let Some(raw) = parent.path.as_deref() else {
        return false;
    };
    if windows_browser_name(raw).is_some() {
        return true;
    }
    let path = Path::new(raw);
    [
        "Google Chrome.app/Contents/MacOS/Google Chrome",
        "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        "Brave Browser.app/Contents/MacOS/Brave Browser",
        "Arc.app/Contents/MacOS/Arc",
        "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "Chromium.app/Contents/MacOS/Chromium",
        "Helium.app/Contents/MacOS/Helium",
    ]
    .iter()
    .any(|bundle| path.ends_with(bundle))
}

/// The class `evidence` supports. Nothing a client says enters here.
///
/// A Developer ID build knows its own code by team and identifier, wherever
/// it runs: a Homebrew or npm `deadbolt`'s daemon takes
/// `/Applications/Deadbolt.app` as the app, and the app's own bundled daemon
/// takes it too. The app's executable is `deadbolt-ui`, which has no CLI
/// commands, so its signature vouches only for the app. An ad-hoc build
/// knows its code by path and code hash: the peer runs from the daemon's own
/// binary or its bundle's app, and is the code signed there.
#[cfg(unix)]
fn classify(evidence: &Evidence, args: &[String], ancestry: &[Ancestor]) -> (CallerClass, Check) {
    match evidence {
        Evidence::Signature {
            code,
            exe,
            app,
            autofill,
            team,
        } => {
            let is = |known: &Option<Known>, id: &str| match team {
                Some(_) => code.signed_as(None, *team, id),
                None => known.is_some_and(|known| {
                    code.runs_from(known.path) && code.signed_as(known.file, None, id)
                }),
            };
            // Only an ad-hoc build needs the app at its bundle's path.
            let placed = team.is_some() || app.is_some_and(|known| code.runs_from(known.path));
            let class = if placed && is(app, APP_ID) {
                CallerClass::App
            } else if is(autofill, AUTOFILL_ID) {
                CallerClass::AutoFill
            } else if is(exe, DAEMON_ID)
                && browser_host_args(args)
                && ancestry.iter().any(browser_ancestor)
            {
                CallerClass::BrowserHost
            } else {
                CallerClass::Caller
            };
            (class, Check::Signature)
        }
        Evidence::None => (CallerClass::Caller, Check::None),
    }
}

/// A peer's info from what was read about it, without a claim.
#[cfg(unix)]
pub fn info(peer: Peer, evidence: &Evidence, process: Process) -> CallerInfo {
    let identified = process.ancestry_complete
        && (matches!(evidence, Evidence::Signature { .. }) || process.exe.is_some());
    let (class, check) = if identified {
        classify(evidence, &process.args, &process.ancestry)
    } else {
        (CallerClass::Caller, Check::None)
    };
    let (program, signature): (Option<String>, Option<Signature>) = match evidence {
        Evidence::Signature { code, .. } => (code.path.clone(), Some(code.signature())),
        Evidence::None => (process.exe.clone(), None),
    };
    let label = label(class, program.as_deref(), &process);
    CallerInfo {
        identified,
        reason: (!identified).then(|| {
            if process.ppid.is_none() {
                "missing live process facts"
            } else if !process.ancestry_complete {
                "incomplete parent chain"
            } else {
                "missing executable identity"
            }
            .into()
        }),
        class,
        check,
        pid: peer.pid,
        pid_version: peer.pid_version,
        uid: peer.uid,
        program,
        signature,
        tty: process.tty,
        started: process.started,
        session_started: process.session_started,
        ancestry: process.ancestry,
        label,
    }
}

#[cfg(windows)]
fn from_windows(
    peer: Peer,
    found: deadbolt_client::peer::windows::IdentifiedPeer,
    own_exe: Option<&Path>,
    own_app: Option<&Path>,
    pinned_build: bool,
) -> CallerInfo {
    use deadbolt_client::peer::windows::same_path;
    let process = found.process;
    let identified = process.ancestry_complete && process.exe.is_some();
    let exe_ref = found.exe.as_deref();
    let is_app_name = exe_ref
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("deadbolt-ui.exe"));
    let is_cli_name = exe_ref
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("deadbolt.exe"));
    let (class, check, signature) = if !identified {
        (CallerClass::Caller, Check::None, None)
    } else if pinned_build {
        if found.authenticode_verified {
            let class = if is_app_name {
                CallerClass::App
            } else if is_cli_name
                && browser_host_args(&process.args)
                && process.ancestry.iter().any(browser_ancestor)
            {
                CallerClass::BrowserHost
            } else {
                CallerClass::Caller
            };
            let sig = Signature {
                signing_id: None,
                team_id: None,
                cdhash: found.signer_hex,
                valid: true,
            };
            (class, Check::Signature, Some(sig))
        } else {
            (CallerClass::Caller, Check::None, None)
        }
    } else {
        let matches_app = exe_ref
            .zip(own_app)
            .is_some_and(|(actual, expected)| same_path(actual, expected));
        let matches_exe = exe_ref
            .zip(own_exe)
            .is_some_and(|(actual, expected)| same_path(actual, expected));
        let class = if matches_app {
            CallerClass::App
        } else if matches_exe
            && browser_host_args(&process.args)
            && process.ancestry.iter().any(browser_ancestor)
        {
            CallerClass::BrowserHost
        } else {
            CallerClass::Caller
        };
        (class, Check::Unverified, None)
    };
    let program = process.exe.clone();
    let label = label(class, program.as_deref(), &process);
    CallerInfo {
        identified,
        reason: (!identified).then(|| {
            if process.ppid.is_none() {
                "missing live process facts"
            } else if !process.ancestry_complete {
                "incomplete parent chain"
            } else {
                "missing executable identity"
            }
            .into()
        }),
        class,
        check,
        pid: peer.pid,
        pid_version: peer.pid_version,
        uid: peer.uid,
        program,
        signature,
        tty: process.tty,
        started: process.started,
        session_started: process.session_started,
        ancestry: process.ancestry,
        label,
    }
}

/// A Linux peer's info from `/proc`: a caller, whatever it runs, labelled
/// as unverified wherever the label shows (whoami, Activity, the app).
#[cfg(any(all(test, unix), target_os = "linux"))]
fn from_proc(peer: Peer, process: Process) -> CallerInfo {
    let mut info = info(peer, &Evidence::None, process);
    info.check = Check::Unverified;
    info.label = format!("{} · {}", info.label, crate::protocol::UNVERIFIED_LINUX);
    info
}

/// Nobody in particular: a status asked for without a connection.
pub fn nobody() -> CallerInfo {
    CallerInfo::unverified("nobody")
}

fn unverified(peer: Option<Peer>, label: &str) -> CallerInfo {
    let mut info = CallerInfo::unverified(label);
    if let Some(peer) = peer {
        info.pid = peer.pid;
        info.pid_version = peer.pid_version;
        info.uid = peer.uid;
    }
    info
}

/// "Ghostty › zsh › deadbolt": the nearest app, the nearest shell, then the
/// program.
fn label(class: CallerClass, program: Option<&str>, process: &Process) -> String {
    let base = |path: &str| {
        Path::new(path)
            .file_name()
            .map_or(path.to_string(), |n| n.to_string_lossy().into_owned())
    };
    let bundle = |path: &str| {
        let (before, _) = path.split_once(".app/")?;
        Some(base(before))
    };
    let host = process.ancestry.iter().find_map(|a| {
        a.path
            .as_deref()
            .and_then(|p| bundle(p).or_else(|| windows_browser_name(p).map(str::to_string)))
    });
    match class {
        CallerClass::App => return "Deadbolt".into(),
        CallerClass::AutoFill => return "macOS AutoFill".into(),
        CallerClass::BrowserHost => {
            return match host {
                Some(browser) => format!("browser host ({browser})"),
                None => "browser host".into(),
            };
        }
        CallerClass::Caller => {}
    }
    let shell = process
        .ancestry
        .iter()
        .map(|a| a.name.trim_start_matches('-'))
        .find(|name| SHELLS.contains(name))
        .map(str::to_string);
    let program = program.map(base);
    let mut parts: Vec<String> = Vec::new();
    for part in [host, shell, program].into_iter().flatten() {
        if parts.last() != Some(&part) {
            parts.push(part);
        }
    }
    if parts.is_empty() {
        "unknown process".into()
    } else {
        parts.join(" › ")
    }
}

#[cfg(test)]
#[cfg(unix)]
pub(super) mod tests {
    use super::*;

    fn peer(pid: u32, version: u32) -> Peer {
        Peer::from_token([501, 501, 20, 501, 20, pid, 100_000, version])
    }

    fn ancestor(pid: u32, name: &str, path: &str) -> Ancestor {
        Ancestor {
            pid,
            name: name.into(),
            path: Some(path.into()),
        }
    }

    pub(in crate::daemon) fn chrome() -> Ancestor {
        ancestor(
            3,
            "Google Chrome",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        )
    }

    /// macOS peer facts for the daemon's signed binary in native-host mode.
    pub(in crate::daemon) fn signed_host(ancestry: Vec<Ancestor>) -> (Peer, CallerInfo) {
        signed(
            DAEMON_ID,
            Process {
                args: vec![
                    "deadbolt".into(),
                    "browser-host".into(),
                    crate::browser::extension_origin(),
                ],
                ancestry,
                ancestry_complete: true,
                ..Process::default()
            },
        )
    }

    pub(in crate::daemon) fn signed(id: &str, process: Process) -> (Peer, CallerInfo) {
        let peer = peer(42, 1);
        let team = Some("TEAM123456");
        let path = std::env::current_exe().unwrap().canonicalize().unwrap();
        let code = at(&path, "e1", team, id);
        let evidence = Evidence::Signature {
            code: &code,
            exe: None,
            app: Some(Known {
                path: &path,
                file: None,
            }),
            autofill: None,
            team,
        };
        (peer, info(peer, &evidence, process))
    }

    #[test]
    fn browser_host_standing_needs_a_browser() {
        let (_, incomplete) = signed(
            DAEMON_ID,
            Process {
                ancestry: vec![chrome()],
                args: vec!["deadbolt".into(), "browser-host".into()],
                ..Process::default()
            },
        );
        assert!(!incomplete.identified);
        assert_eq!(incomplete.class, CallerClass::Caller);
        for name in [
            "Google Chrome",
            "Google Chrome for Testing",
            "Brave Browser",
            "Arc",
            "Microsoft Edge",
            "Chromium",
            "Helium",
        ] {
            let path = format!("/Applications/{name}.app/Contents/MacOS/{name}");
            let (_, info) =
                signed_host(vec![ancestor(4, "sh", "/bin/sh"), ancestor(3, name, &path)]);
            assert_eq!(info.class, CallerClass::BrowserHost, "{name}");
        }
        for parents in [vec![], vec![ancestor(3, "Google Chrome", "/bin/sh")]] {
            assert_eq!(signed_host(parents).1.class, CallerClass::Caller);
        }
        let callers = Callers::new();
        let (peer, host) = signed_host(vec![chrome()]);
        callers.cache_for_test(peer, host);
        assert_eq!(callers.identify(Ok(peer)).class, CallerClass::BrowserHost);
    }

    fn at(path: &Path, cdhash: &str, team: Option<&str>, id: &str) -> CodeSignature {
        CodeSignature {
            path: Some(path.display().to_string()),
            signing_id: Some(id.into()),
            team_id: team.map(Into::into),
            cdhash: Some(cdhash.into()),
            valid: true,
        }
    }

    /// An ad-hoc build's app is the code at its own bundle's app path: the
    /// same bytes run from anywhere else are a caller, as is other code
    /// there. The browser host is the daemon's own binary, run as one.
    #[test]
    fn the_app_is_the_code_in_the_daemons_own_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let app_path = root.join("MacOS/Deadbolt");
        let autofill_path =
            root.join("PlugIns/DeadboltAutoFill.appex/Contents/MacOS/DeadboltAutoFill");
        let exe_path = root.join("Helpers/deadbolt");
        let elsewhere = root.join("Copy");
        for path in [&app_path, &autofill_path, &exe_path, &elsewhere] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"").unwrap();
        }
        let app_file = at(&app_path, "a1", None, APP_ID);
        let autofill_file = at(&autofill_path, "af1", None, AUTOFILL_ID);
        let exe_file = at(&exe_path, "e1", None, DAEMON_ID);
        let class_of = |code: CodeSignature, args: &[String]| {
            let evidence = Evidence::Signature {
                code: &code,
                exe: Some(Known {
                    path: &exe_path,
                    file: Some(&exe_file),
                }),
                app: Some(Known {
                    path: &app_path,
                    file: Some(&app_file),
                }),
                autofill: Some(Known {
                    path: &autofill_path,
                    file: Some(&autofill_file),
                }),
                team: None,
            };
            classify(&evidence, args, &[chrome()]).0
        };
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            class_of(at(&app_path, "a1", None, "x"), &[]),
            CallerClass::App
        );
        assert_eq!(
            class_of(at(&autofill_path, "af1", None, "x"), &[]),
            CallerClass::AutoFill
        );
        assert_eq!(
            class_of(at(&elsewhere, "af1", None, AUTOFILL_ID), &[]),
            CallerClass::Caller
        );
        // A relocated copy of the app, byte for byte, is a caller.
        assert_eq!(
            class_of(at(&elsewhere, "a1", None, APP_ID), &[]),
            CallerClass::Caller
        );
        assert_eq!(
            class_of(at(&app_path, "zz", None, APP_ID), &[]),
            CallerClass::Caller
        );
        let mut forged = at(&app_path, "a1", None, APP_ID);
        forged.valid = false;
        assert_eq!(class_of(forged, &[]), CallerClass::Caller);

        let host = args(&["deadbolt", "chrome-extension://abc/"]);
        assert_eq!(
            class_of(at(&exe_path, "e1", None, "x"), &host),
            CallerClass::BrowserHost
        );
        let mode = args(&["deadbolt", "browser-host", "chrome-extension://abc/"]);
        assert_eq!(
            class_of(at(&exe_path, "e1", None, "x"), &mode),
            CallerClass::BrowserHost
        );
        // The same binary running anything else is a caller, and so is any
        // other code saying it's the browser host.
        let cli = args(&["deadbolt", "get", "github"]);
        assert_eq!(
            class_of(at(&exe_path, "e1", None, "x"), &cli),
            CallerClass::Caller
        );
        assert_eq!(
            class_of(at(&elsewhere, "e1", None, "x"), &host),
            CallerClass::Caller
        );
        assert_eq!(
            classify(&Evidence::None, &host, &[chrome()]),
            (CallerClass::Caller, Check::None)
        );
    }

    /// A Developer ID build's app is the app its own team signed as
    /// `anomaly.deadbolt`, and nothing ad-hoc, wherever it runs: its
    /// executable is `deadbolt-ui`, which runs only the app.
    #[test]
    fn a_signed_build_knows_its_app_by_team_and_identifier() {
        let team = Some("TEAM123456");
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("MacOS/Deadbolt");
        let elsewhere = root.join("Copy");
        for file in [&path, &elsewhere] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, b"").unwrap();
        }
        let class_of = |code: CodeSignature, args: &[String]| {
            let evidence = Evidence::Signature {
                code: &code,
                exe: None,
                app: Some(Known {
                    path: &path,
                    file: None,
                }),
                autofill: None,
                team,
            };
            classify(&evidence, args, &[chrome()]).0
        };
        assert_eq!(
            class_of(at(&path, "a1", team, APP_ID), &[]),
            CallerClass::App
        );
        assert_eq!(
            class_of(at(&elsewhere, "a1", team, APP_ID), &[]),
            CallerClass::App
        );
        assert_eq!(
            class_of(at(&elsewhere, "af1", team, AUTOFILL_ID), &[]),
            CallerClass::AutoFill
        );
        assert_eq!(
            class_of(at(&elsewhere, "af1", None, AUTOFILL_ID), &[]),
            CallerClass::Caller
        );
        assert_eq!(
            class_of(at(&path, "a1", None, APP_ID), &[]),
            CallerClass::Caller
        );
        let other = Some("OTHER12345");
        assert_eq!(
            class_of(at(&path, "a1", other, APP_ID), &[]),
            CallerClass::Caller
        );
        assert_eq!(
            class_of(at(&path, "a1", team, DAEMON_ID), &[]),
            CallerClass::Caller
        );
        let host = vec!["deadbolt".into(), "chrome-extension://abc/".into()];
        assert_eq!(
            class_of(at(&elsewhere, "e1", team, DAEMON_ID), &host),
            CallerClass::BrowserHost
        );
    }

    /// The split install: a signed Homebrew/npm `deadbolt` runs the daemon
    /// outside any bundle, and a signed `/Applications/Deadbolt.app` talks to
    /// it. The daemon takes the app as the app; an ad-hoc build doesn't, since
    /// it knows its app only by its own bundle's path.
    #[test]
    fn a_signed_standalone_daemon_takes_the_signed_app() {
        let app = Path::new("/Applications/Deadbolt.app/Contents/MacOS/Deadbolt");
        let autofill = Path::new(
            "/Applications/Deadbolt.app/Contents/PlugIns/DeadboltAutoFill.appex/Contents/MacOS/DeadboltAutoFill",
        );
        let exe = Path::new("/opt/homebrew/bin/deadbolt");
        assert_eq!(app_beside(exe), None);
        let class_of = |code: CodeSignature, team: Option<&str>| {
            let evidence = Evidence::Signature {
                code: &code,
                exe: Some(Known {
                    path: exe,
                    file: None,
                }),
                app: None,
                autofill: None,
                team,
            };
            classify(&evidence, &[], &[]).0
        };
        let team = Some("TEAM123456");
        assert_eq!(
            class_of(at(app, "a1", team, APP_ID), team),
            CallerClass::App
        );
        assert_eq!(
            class_of(at(autofill, "af1", team, AUTOFILL_ID), team),
            CallerClass::AutoFill
        );
        assert_eq!(
            class_of(at(app, "a1", Some("OTHER12345"), APP_ID), team),
            CallerClass::Caller
        );
        assert_eq!(
            class_of(at(app, "a1", team, DAEMON_ID), team),
            CallerClass::Caller
        );
        // Ad hoc: with no bundle beside the daemon, nothing is the app.
        assert_eq!(
            class_of(at(app, "a1", None, APP_ID), None),
            CallerClass::Caller
        );
        assert_eq!(
            class_of(at(autofill, "af1", None, AUTOFILL_ID), None),
            CallerClass::Caller
        );
    }

    /// Linux names a peer's program from `/proc`, which a process can race:
    /// even one running the app's path is a caller, marked unverified.
    #[test]
    fn a_linux_peer_is_an_unverified_caller() {
        let process = Process {
            exe: Some("/usr/lib/deadbolt/deadbolt-ui".into()),
            args: vec!["deadbolt".into(), "chrome-extension://abc/".into()],
            ..Process::default()
        };
        let info = from_proc(peer(77, 1), process);
        assert_eq!(info.class, CallerClass::Caller);
        assert_eq!(info.check, Check::Unverified);
        assert_eq!(
            info.program.as_deref(),
            Some("/usr/lib/deadbolt/deadbolt-ui")
        );
        assert_eq!(info.label, "deadbolt-ui · unverified (Linux)");
    }

    #[test]
    fn labels_name_the_host_and_the_shell() {
        let process = Process {
            ancestry: vec![
                ancestor(10, "-zsh", "/bin/zsh"),
                ancestor(9, "login", "/usr/bin/login"),
                ancestor(
                    8,
                    "ghostty",
                    "/Applications/Ghostty.app/Contents/MacOS/ghostty",
                ),
                ancestor(1, "launchd", "/sbin/launchd"),
            ],
            ..Process::default()
        };
        let label =
            |class, process: &Process| super::label(class, Some("/opt/bin/deadbolt"), process);
        assert_eq!(
            label(CallerClass::Caller, &process),
            "Ghostty › zsh › deadbolt"
        );
        let brave = Process {
            ancestry: vec![ancestor(
                30,
                "Brave Browser",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            )],
            ..Process::default()
        };
        assert_eq!(
            label(CallerClass::BrowserHost, &brave),
            "browser host (Brave Browser)"
        );
        assert_eq!(label(CallerClass::App, &brave), "Deadbolt");
        assert_eq!(label(CallerClass::AutoFill, &brave), "macOS AutoFill");
    }

    #[test]
    fn the_app_sits_beside_the_daemon() {
        assert_eq!(
            app_beside(Path::new("/A/Deadbolt.app/Contents/Helpers/deadbolt")),
            Some(PathBuf::from("/A/Deadbolt.app/Contents/MacOS/Deadbolt"))
        );
        assert_eq!(
            autofill_beside(Path::new("/A/Deadbolt.app/Contents/Helpers/deadbolt")),
            Some(PathBuf::from(
                "/A/Deadbolt.app/Contents/PlugIns/DeadboltAutoFill.appex/Contents/MacOS/DeadboltAutoFill"
            ))
        );
        assert_eq!(autofill_beside(Path::new("/w/target/debug/deadbolt")), None);
        // Outside a bundle there's no app, development builds included.
        assert_eq!(app_beside(Path::new("/w/target/debug/deadbolt")), None);
    }

    /// The CLI and the app send a passphrase only to a daemon running the
    /// binary they expect, from that very path: the same bytes copied
    /// elsewhere aren't it.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_daemon_check_wants_that_very_binary() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let me = crate::caller::own_exe().unwrap();
        assert_eq!(
            deadbolt_client::peer::check(&ours, &me).unwrap(),
            deadbolt_client::peer::Accepted::Expected
        );
        let other = std::fs::canonicalize("/bin/sh").unwrap();
        let refused = deadbolt_client::peer::check(&ours, &other).unwrap_err();
        assert!(refused.contains("not /bin/sh"), "{refused}");

        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("deadbolt");
        std::fs::copy(&me, &copy).unwrap();
        let refused = deadbolt_client::peer::check(&ours, &copy).unwrap_err();
        assert!(refused.contains("not "), "a copy is refused: {refused}");
    }

    /// A peer is looked up by its whole audit token: once a pid version is
    /// gone, the token names nobody, even if the pid lives on. Our own test
    /// binary, as the daemon's own `deadbolt` outside a bundle, is a caller
    /// identified by its signature.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_token_from_another_pid_version_is_an_exited_process() {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let me = Peer::of(&ours).unwrap();
        drop(theirs);
        assert_eq!(me.pid, std::process::id());
        let callers = Callers::new();
        let found = callers.identify(Ok(me));
        assert!(found.identified, "{found:?}");
        assert_eq!(found.check, Check::Signature);
        assert_eq!(found.class, CallerClass::Caller);
        assert!(found.signature.unwrap().cdhash.is_some());
        assert_eq!(found.ancestry.last().unwrap().pid, 1);

        let mut token = me.token.unwrap();
        token[7] = token[7].wrapping_add(1);
        let stale = Peer::from_token(token);
        let gone = Callers::new().identify(Ok(stale));
        assert!(!gone.identified);
        assert_eq!(gone.label, "exited process");
        assert_eq!(gone.signature, None);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_live_cached_peer_keeps_its_first_ancestry_after_reparenting() {
        use std::process::Stdio;
        use std::time::Duration;
        use tokio::{net::UnixListener, process::Command, time::timeout};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let mut parent = Command::new("/bin/sh")
            .args(["-c", "python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.recv(1)' \"$1\" & read -r keepalive", "fixture"])
            .arg(path).stdin(Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        let limit = Duration::from_secs(10);
        let (stream, _) = timeout(limit, listener.accept()).await.unwrap().unwrap();
        let peer = Peer::of(&stream).unwrap();
        let callers = Callers::new();
        let first = callers.identify(Ok(peer));
        assert!(first.identified);
        assert!(first.ancestry.iter().any(|a| Some(a.pid) == parent.id()));
        drop(parent.stdin.take());
        timeout(limit, parent.wait()).await.unwrap().unwrap();
        assert_eq!(callers.identify(Ok(peer)), first);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cache_capacity_is_not_a_gate_and_stale_versions_do_not_pin_slots() {
        let (stream, _other) = std::os::unix::net::UnixStream::pair().unwrap();
        let token = Peer::of(&stream).unwrap().token.unwrap();
        let mut stale = token;
        stale[7] = stale[7].wrapping_add(1);
        let person = CallerInfo {
            identified: true,
            reason: None,
            ..CallerInfo::unverified("terminal")
        };
        let mut cache = LivePeers::<1>::default();
        cache.entries.insert(token, person.clone());
        let other = peer(100, 1).token.unwrap();
        let result = cache.remember(other, person.clone());
        assert_eq!(result, person);
        assert!(cache.entries.contains_key(&token) && !cache.entries.contains_key(&other));

        cache.entries.clear();
        cache.entries.insert(stale, person.clone());
        cache.remember(token, person);
        assert!(cache.entries.contains_key(&token) && !cache.entries.contains_key(&stale));
    }
}

#[cfg(test)]
mod windows_caller_tests {
    use super::*;

    #[test]
    fn windows_three_arg_native_messaging_launch_is_accepted_and_validated() {
        let origin = crate::browser::extension_origin();
        assert!(is_parent_window_arg("--parent-window=123456"));
        assert!(!is_parent_window_arg("--parent-window="));
        assert!(!is_parent_window_arg("--parent-window=123abc"));
        assert!(!is_parent_window_arg("--parent-window=-1"));

        assert!(browser_host_args(&[
            "deadbolt.exe".into(),
            origin.clone(),
            "--parent-window=65536".into(),
        ]));
        assert!(!browser_host_args(&[
            "deadbolt.exe".into(),
            origin.clone(),
            "--parent-window=notdigits".into(),
        ]));
        assert!(!browser_host_args(&[
            "deadbolt.exe".into(),
            origin,
            "--other-flag=1".into(),
        ]));
    }

    #[test]
    fn windows_browser_executables_are_recognized_as_ancestors() {
        for exe in [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"C:\Users\Alice\AppData\Local\Arc\Application\Arc.exe",
            r"C:\Users\Alice\AppData\Local\Helium\Application\helium.exe",
        ] {
            let ancestor = Ancestor {
                pid: 42,
                name: "browser".into(),
                path: Some(exe.into()),
            };
            assert!(
                browser_ancestor(&ancestor),
                "expected browser ancestor: {exe}"
            );
        }
        let non_browser = Ancestor {
            pid: 99,
            name: "powershell.exe".into(),
            path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into()),
        };
        assert!(!browser_ancestor(&non_browser));
    }
}
