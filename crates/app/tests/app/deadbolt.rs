//! The binaries the tests run: the app itself, `deadbolt-ui`, headless, and
//! `deadbolt` for a real daemon (`support`).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// `deadbolt-ui`: the app in its own process, taking Rune's flags.
pub fn ui() -> Command {
    Command::new(env!("CARGO_BIN_EXE_deadbolt-ui"))
}

/// `DEADBOLT_BIN`, else the `deadbolt` cargo already built next to this test
/// (`cargo test --workspace` builds it for the CLI's own tests), else one
/// built here into the test's own target dir, which doesn't wait on the outer
/// build's lock but compiles the CLI from scratch.
pub fn deadbolt() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(find_deadbolt).clone()
}

fn profile_dir_of_test(exe: &Path) -> Option<&Path> {
    let parent = exe.parent()?;
    // Classic layout: `target/<profile>/deps/<test>`.
    if parent.file_name().is_some_and(|n| n == "deps") {
        return parent.parent();
    }
    // New Cargo build-dir layout: `target/<profile>/build/<pkg>/<hash>/out/<test>`.
    if parent.file_name().is_some_and(|n| n == "out") {
        let build_dir = parent.parent()?.parent()?.parent()?;
        if build_dir.file_name().is_some_and(|n| n == "build") {
            return build_dir.parent();
        }
    }
    None
}

fn find_deadbolt() -> PathBuf {
    if let Some(bin) = std::env::var_os("DEADBOLT_BIN") {
        let path = PathBuf::from(bin);
        assert!(
            path.is_file(),
            "DEADBOLT_BIN does not point to an existing file: {}",
            path.display()
        );
        return path;
    }
    let bin_name = format!("deadbolt{}", std::env::consts::EXE_SUFFIX);
    let ui_sibling = Path::new(env!("CARGO_BIN_EXE_deadbolt-ui"))
        .parent()
        .map(|dir| dir.join(&bin_name));
    if let Some(bin) = ui_sibling.filter(|bin| bin.is_file()) {
        return bin;
    }
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(profile_dir_of_test(&exe)?.join(&bin_name)));
    if let Some(bin) = sibling.filter(|bin| bin.is_file()) {
        return bin;
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli");
    let out = Command::new(env!("CARGO"))
        .args([
            "build",
            "--quiet",
            "-p",
            "deadbolt-cli",
            "--message-format=json",
        ])
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target)
        .stderr(Stdio::inherit())
        .output()
        .expect("running cargo");
    assert!(out.status.success(), "building deadbolt-cli failed");
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find_map(|v| {
            let is_deadbolt = v["target"]["name"].as_str() == Some("deadbolt");
            is_deadbolt
                .then(|| v["executable"].as_str().map(PathBuf::from))
                .flatten()
        })
        .expect("cargo reported no deadbolt executable")
}
