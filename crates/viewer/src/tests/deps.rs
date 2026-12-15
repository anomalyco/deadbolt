//! The viewer runs inside a mobile extension's memory budget: nothing heavy
//! may reach it. Resolves the viewer's normal runtime graph with Cargo for
//! each target the iOS and Android builds produce, rather than walking
//! `Cargo.lock`, which includes target-specific dependencies (such as
//! `deadbolt-os`'s Windows-only `tokio`) that mobile never builds.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// The viewer targets built by `ios/scripts/build.sh` and
/// `android/build-apk.sh`.
const TARGETS: [&str; 3] = [
    "aarch64-apple-ios",
    "aarch64-apple-ios-sim",
    "aarch64-linux-android",
];

const BANNED: [&str; 9] = [
    "argon2",
    "tokio",
    "iroh",
    "reqwest",
    "hyper",
    "redb",
    "rune",
    "wgpu",
    "deadbolt-net",
];

fn resolved_normal_deps(target: &str) -> BTreeSet<String> {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(&workspace)
        .args([
            "tree",
            "--package",
            "deadbolt-viewer",
            "--target",
            target,
            "--edges",
            "normal",
            "--prefix",
            "none",
            "--format",
            "{p}",
            "--locked",
            "--offline",
            "--manifest-path",
        ])
        .arg(workspace.join("Cargo.toml"))
        .output()
        .unwrap_or_else(|error| panic!("failed to run Cargo tree for {target}: {error}"));
    assert!(
        output.status.success(),
        "Cargo tree for {target} failed with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let stdout = String::from_utf8(output.stdout).unwrap_or_else(|error| {
        panic!("Cargo tree for {target} emitted non-UTF-8 output: {error}")
    });
    let names: BTreeSet<String> = stdout
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect();
    assert!(
        !names.is_empty(),
        "Cargo tree for {target} produced no dependency names"
    );
    names
}

#[test]
fn nothing_heavy_reaches_the_viewer() {
    for target in TARGETS {
        let seen = resolved_normal_deps(target);
        assert!(
            seen.contains("deadbolt-viewer")
                && seen.contains("deadbolt-pack")
                && seen.contains("deadbolt-core"),
            "Cargo tree for {target} missed the viewer, deadbolt-pack or deadbolt-core: {seen:?}"
        );
        let banned: Vec<&String> = seen
            .iter()
            .filter(|name| {
                BANNED.iter().any(|b| {
                    name.as_str() == *b
                        || name.starts_with(&format!("{b}-"))
                        || name.starts_with(&format!("{b}_"))
                })
            })
            .collect();
        assert!(
            banned.is_empty(),
            "the viewer on {target} reaches {banned:?}"
        );
    }
}
