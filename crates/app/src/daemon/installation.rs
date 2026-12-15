//! Recovery after a bundled client loses its daemon. Only the request worker
//! inspects installations or starts a new process. Never retarget the client.
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::binary;
use crate::daemon::Done;

const MAIN: &str = "Contents/MacOS/Deadbolt";
const HELPER: &str = "Contents/Helpers/deadbolt";
const REQUIREMENT: &str = include_str!("../../update-requirement.txt");

#[derive(Debug, Clone, PartialEq)]
pub enum Recovery {
    Moved(PathBuf),
    Restarting,
    Failed(PathBuf),
    Damaged,
    Missing,
    Ambiguous,
}

impl Recovery {
    pub fn title(&self) -> &'static str {
        match self {
            Self::Moved(_) | Self::Restarting | Self::Failed(_) => "Deadbolt has moved",
            Self::Damaged => "Deadbolt needs repair",
            Self::Missing => "Can’t find Deadbolt",
            Self::Ambiguous => "Choose a copy of Deadbolt",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::Moved(_) | Self::Restarting => {
                "Restart Deadbolt to continue using it from its new location."
            }
            Self::Failed(_) => {
                "Deadbolt couldn’t restart. Try again or quit and open Deadbolt from Applications."
            }
            Self::Damaged => {
                "A required part of Deadbolt is missing or damaged. Reinstall Deadbolt, then open it again."
            }
            Self::Missing => {
                "Quit and reopen Deadbolt from its new location. If you deleted it, reinstall Deadbolt."
            }
            Self::Ambiguous => {
                "Quit Deadbolt, then open the copy you want to use from Applications."
            }
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Moved(_) | Self::Failed(_) => "Restart Deadbolt",
            Self::Restarting => "Restarting…",
            _ => "Try again",
        }
    }
}

// Reject links before looking inside them, including a linked Applications
// directory or a linked Contents/Helpers inside an otherwise real bundle.
fn metadata(path: &Path) -> io::Result<fs::Metadata> {
    let mut prefix = PathBuf::new();
    if let Some(parent) = path.parent() {
        for component in parent.components() {
            prefix.push(component);
            if !prefix.symlink_metadata()?.is_dir() {
                return Err(io::ErrorKind::NotADirectory.into());
            }
        }
    }
    path.symlink_metadata()
}

fn identity(path: &Path) -> Option<(u64, u64)> {
    let file = metadata(path).ok()?;
    file.is_file().then(|| (file.dev(), file.ino()))
}

pub(super) struct Installation {
    original: PathBuf,
    running: Option<(u64, u64)>,
    locations: Vec<PathBuf>,
}

impl Installation {
    pub(super) fn capture(helper: &Path) -> Option<Self> {
        // A development DEADBOLT_BIN override can also look like a bundle.
        let exe = binary::resolved(std::env::current_exe().ok()?);
        if !exe.ends_with(MAIN) || binary::bundled(&exe)?.as_path() != helper {
            return None;
        }
        Self::from_helper(helper)
    }

    fn from_helper(helper: &Path) -> Option<Self> {
        if !binary::is_helper(helper) {
            return None;
        }
        let original = helper.ancestors().nth(3)?.to_owned();
        let running = identity(&original.join(MAIN));
        let mut locations = vec![PathBuf::from("/Applications/Deadbolt.app")];
        if let Some(home) = std::env::home_dir().filter(|p| p.is_absolute()) {
            locations.push(home.join("Applications/Deadbolt.app"));
        }
        Some(Self {
            original,
            running,
            locations,
        })
    }

    fn diagnose(&self, verify: impl Fn(&Path) -> bool) -> Option<Recovery> {
        let mut damaged = match metadata(&self.original) {
            Ok(dir) if dir.is_dir() => {
                let helper = self.original.join(HELPER);
                return (identity(&helper).is_none()
                    || !binary::executable(&helper)
                    || (deadbolt_client::peer::team().is_some() && !verify(&self.original)))
                .then_some(Recovery::Damaged);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Ok(_) => true,
            Err(_) => return Some(Recovery::Damaged),
        };
        let mut found = None;
        for path in &self.locations {
            match metadata(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Ok(meta) if meta.is_dir() && verify(path) => {}
                _ => {
                    damaged = true;
                    continue;
                }
            }
            if found.replace(path).is_some() {
                return Some(Recovery::Ambiguous);
            }
        }
        // A different installation, even a signed one, is a manual choice.
        Some(match found {
            Some(path) if self.running.is_some() && identity(&path.join(MAIN)) == self.running => {
                Recovery::Moved(path.clone())
            }
            None if damaged => Recovery::Damaged,
            _ => Recovery::Missing,
        })
    }

    pub(super) fn check(&self, done: Done) -> Done {
        let failure = match &done {
            Done::Connected(Err(e))
            | Done::Unlocked(Err(e))
            | Done::UnlockedBiometric(Err((e, _))) => e,
            _ => return done,
        };
        if failure.code.is_none()
            && let Some(reason) = self.diagnose(verified)
        {
            return Done::Installation(reason);
        }
        done
    }

    fn restart(
        &self,
        target: PathBuf,
        verify: impl Fn(&Path) -> bool,
        open: impl FnOnce(&Path) -> bool,
    ) -> Done {
        match self.diagnose(verify) {
            Some(Recovery::Moved(path)) if path == target => {
                if open(&path) {
                    Done::Restarted
                } else {
                    Done::Installation(Recovery::Failed(path))
                }
            }
            Some(Recovery::Moved(_)) | None => Done::Installation(Recovery::Missing),
            Some(other) => Done::Installation(other),
        }
    }
}

fn signed(path: &Path, requirement: &str, deep: bool) -> bool {
    let mut cmd = Command::new("/usr/bin/codesign");
    cmd.args(["--verify", "--strict", "--all-architectures"]);
    if deep {
        cmd.arg("--deep");
    }
    cmd.arg(format!("-R={requirement}"))
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success())
}

// Same Developer ID and identifier substitution as the updater. Only the
// enclosing app must be notarized.
fn helper_requirement(requirement: &str) -> String {
    requirement
        .trim()
        .replace(
            "identifier \"anomaly.deadbolt\"",
            &format!("identifier \"{}\"", deadbolt_client::peer::DAEMON_ID),
        )
        .trim_end_matches(" and notarized")
        .to_string()
}

fn verified(app: &Path) -> bool {
    let helper = app.join(HELPER);
    let enclave = helper.with_file_name("deadbolt-enclave");
    let main = app.join(MAIN);
    let plist = app.join("Contents/Info.plist");
    let value = |key: &str, expected: &str| {
        Command::new("/usr/bin/plutil")
            .args(["-extract", key, "raw", "-o", "-"])
            .arg(&plist)
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|out| {
                out.status.success()
                    && out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout) == expected.as_bytes()
            })
    };
    [&main, &helper, &enclave, &plist].into_iter().all(|p| {
        metadata(p).is_ok_and(|entry| entry.is_file())
            && p.canonicalize().is_ok_and(|real| real == *p)
    }) && [&main, &helper, &enclave]
        .into_iter()
        .all(|p| binary::executable(p))
        && signed(app, REQUIREMENT.trim(), true)
        && signed(&helper, &helper_requirement(REQUIREMENT), false)
        && value("CFBundleIdentifier", deadbolt_client::peer::APP_ID)
        && value("CFBundleExecutable", "Deadbolt")
        && crate::enclave::verify(&enclave).is_ok()
}

// LaunchServices must start another instance, not activate this one.
// Going through `deadbolt app` would also reactivate the stale window.
fn open_command(path: &Path, extra: &[String]) -> Command {
    use crate::panel::window::{ASK_HOST_FLAG, FLAG as PANEL_FLAG};

    // Match startup's panel-first precedence. Forward only the constant
    // naming the mode, never the rest of the original invocation.
    let mut open = Command::new("/usr/bin/open");
    open.env_clear().stdin(Stdio::null()).arg("-n");
    if extra.iter().any(|arg| arg == PANEL_FLAG) {
        open.arg("-a").arg(path).args(["--args", PANEL_FLAG]);
    } else if extra.iter().any(|arg| arg == ASK_HOST_FLAG) {
        open.args(["-g", "-a"])
            .arg(path)
            .args(["--args", ASK_HOST_FLAG]);
    } else {
        open.arg(path);
    }
    open
}

pub(super) fn reopen(installation: Option<&Installation>, target: PathBuf) -> Done {
    let Some(installation) = installation else {
        return Done::Installation(Recovery::Missing);
    };
    installation.restart(target, verified, |path| {
        open_command(path, rune::extra_args())
            .output()
            .is_ok_and(|out| out.status.success())
    })
}

#[cfg(test)]
mod tests;
