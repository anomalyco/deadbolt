//! Compiles the macOS Secure Enclave helper (`deadbolt-enclave`), or takes a
//! prebuilt, already-signed one from `DEADBOLT_ENCLAVE_PREBUILT` (release
//! builds, docs/releasing.md), and pins its SHA-256 for every binary that
//! checks it: `deadbolt` before it runs the helper, and `deadbolt-ui` before it
//! sends a passphrase to its daemon (docs/touch-id.md). One build script, run
//! once per target and profile, so both pin the same bytes.

use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

#[expect(
    clippy::disallowed_methods,
    reason = "build-time composition root reads Cargo target env"
)]
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=swift");
    println!("cargo:rerun-if-changed=windows");
    println!("cargo:rerun-if-env-changed=DEADBOLT_APPLE_TEAM_ID");
    println!("cargo:rerun-if-env-changed=DEADBOLT_TEAM_ID");
    println!("cargo:rerun-if-env-changed=DEADBOLT_APPLE_SIGNING_IDENTITY");
    println!("cargo:rerun-if-env-changed=DEADBOLT_ENCLAVE_PREBUILT");
    println!("cargo:rerun-if-env-changed=DEADBOLT_ENCLAVE_SHA256_PEER");
    println!("cargo:rerun-if-env-changed=DEADBOLT_HELLO_PREBUILT");

    // As crates/client/build.rs: the same team signs the daemon and this
    // helper, so a team that names no code is refused here too.
    let given = |name| {
        std::env::var(name)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && v != "-")
    };
    let identity = given("DEADBOLT_APPLE_SIGNING_IDENTITY");
    let team = given("DEADBOLT_APPLE_TEAM_ID")
        .or_else(|| given("DEADBOLT_TEAM_ID"))
        .or_else(|| identity.as_deref().and_then(team_of));
    if let (Some(identity), None) = (&identity, &team) {
        panic!(
            "DEADBOLT_APPLE_SIGNING_IDENTITY ({identity}) names no team: set DEADBOLT_APPLE_TEAM_ID"
        );
    }
    if let Some(team) = &team
        && !(team.len() == 10 && team.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        panic!("{team} isn't an Apple team ID");
    }

    let prebuilt = std::env::var_os("DEADBOLT_ENCLAVE_PREBUILT")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from);
    let hello_prebuilt = std::env::var_os("DEADBOLT_HELLO_PREBUILT")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from);
    match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("macos") => {
            if let Err(reason) = build_macos_enclave_helpers(
                prebuilt.as_deref(),
                identity.as_deref(),
                team.as_deref(),
            ) {
                // A release build must never quietly ship without Touch ID.
                assert!(
                    prebuilt.is_none(),
                    "DEADBOLT_ENCLAVE_PREBUILT is set, but: {reason}"
                );
                println!("cargo:warning=building without Touch ID helper: {reason}");
                emit_empty_enclave_env();
            }
        }
        Ok("windows") => {
            if let Err(reason) = build_windows_hello_helpers(hello_prebuilt.as_deref()) {
                assert!(
                    hello_prebuilt.is_none(),
                    "DEADBOLT_HELLO_PREBUILT is set, but: {reason}"
                );
                panic!("building Windows Hello helper failed: {reason}");
            }
        }
        _ => emit_empty_enclave_env(),
    }
}

fn emit_empty_enclave_env() {
    println!("cargo:rustc-env=DEADBOLT_ENCLAVE_SHA256=");
    println!("cargo:rustc-env=DEADBOLT_ENCLAVE_PEER_SHA256=");
    println!("cargo:rustc-env=DEADBOLT_ENCLAVE_STAGED_BIN=");
    println!("cargo:rustc-env=DEADBOLT_ENCLAVE_TEST_BIN=");
    println!("cargo:rustc-env=DEADBOLT_ENCLAVE_TEST_SHA256=");
}

#[expect(
    clippy::disallowed_methods,
    reason = "build script reads Cargo TARGET env to compile the macOS Secure Enclave helper"
)]
fn build_macos_enclave_helpers(
    prebuilt: Option<&Path>,
    signing_identity: Option<&str>,
    signing_team: Option<&str>,
) -> Result<(), String> {
    let swift_srcs = [PathBuf::from("swift/enclave.swift")];
    let build_rs = PathBuf::from("build.rs");
    let plist_path = PathBuf::from("swift/Info.plist");
    let out_dir =
        PathBuf::from(std::env::var_os("OUT_DIR").ok_or_else(|| "OUT_DIR is not set".to_string())?);

    let prod_bin = out_dir.join("deadbolt-enclave");
    let test_bin = out_dir.join("deadbolt-enclave-test");

    let target_triple = std::env::var("TARGET").ok().and_then(|target| {
        if target.starts_with("aarch64-") {
            Some("arm64-apple-macosx12.0")
        } else if target.starts_with("x86_64-") {
            Some("x86_64-apple-macosx12.0")
        } else {
            None
        }
    });

    // Where the production helper came from: a prebuilt directory or the
    // signing identity and team. A change rebuilds both helpers.
    let source = match prebuilt {
        Some(dir) => format!("prebuilt:{}", dir.display()),
        None => format!(
            "{}:{}",
            signing_identity.unwrap_or("-"),
            signing_team.unwrap_or("-")
        ),
    };
    let id_stamp = out_dir.join("deadbolt-enclave.signing-identity");
    let prev_identity = std::fs::read_to_string(&id_stamp).ok();
    let identity_changed = prev_identity.as_deref() != Some(source.as_str());

    let entitlements = match (signing_identity, signing_team) {
        (Some(_), Some(team)) => {
            let path = out_dir.join("enclave.entitlements");
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                 <plist version=\"1.0\">\n\
                 <dict>\n\
                 \x20   <key>com.apple.security.application-groups</key>\n\
                 \x20   <array>\n\
                 \x20       <string>{team}.anomaly.deadbolt</string>\n\
                 \x20   </array>\n\
                 </dict>\n\
                 </plist>\n"
            );
            // Keep the mtime stable when the team didn't change, so the
            // rebuild check below can trust it as a dependency.
            if std::fs::read_to_string(&path).ok().as_deref() != Some(xml.as_str()) {
                std::fs::write(&path, xml).map_err(|e| format!("write {}: {e}", path.display()))?;
            }
            Some(path)
        }
        _ => None,
    };

    match prebuilt {
        Some(dir) => copy_prebuilt(dir, &prod_bin)?,
        None => compile_one(
            &swift_srcs,
            &build_rs,
            &plist_path,
            target_triple,
            signing_identity,
            entitlements.as_deref(),
            identity_changed,
            false,
            &prod_bin,
        )?,
    }
    compile_one(
        &swift_srcs,
        &build_rs,
        &plist_path,
        target_triple,
        None,
        None,
        identity_changed,
        true,
        &test_bin,
    )?;
    std::fs::write(&id_stamp, &source).map_err(|e| format!("write {}: {e}", id_stamp.display()))?;

    let prod_bytes =
        std::fs::read(&prod_bin).map_err(|e| format!("read {}: {e}", prod_bin.display()))?;
    let test_bytes =
        std::fs::read(&test_bin).map_err(|e| format!("read {}: {e}", test_bin.display()))?;

    let prod_sha = sha256_hex(&prod_bytes);
    let peer_sha = match prebuilt.and_then(|dir| prebuilt_peer_sha256(dir).transpose()) {
        Some(res) => res?,
        None => explicit_peer_sha256()?.unwrap_or_default(),
    };
    let test_sha = sha256_hex(&test_bytes);

    // Copy the production helper next to the compiled binaries in the
    // Cargo profile directory (`target/<triple?>/<profile>/deadbolt-enclave`)
    // so `bundle.sh` and release packaging reuse the exact signed binary that
    // `build.rs` hashed. OUT_DIR is `<profile>/build/deadbolt-enclave-<hash>/out`
    // before Cargo 1.100 and `<profile>/build/deadbolt-enclave/<hash>/out` since.
    let profile_dir = out_dir
        .ancestors()
        .find(|dir| dir.file_name().is_some_and(|name| name == "build"))
        .and_then(Path::parent)
        .ok_or_else(|| format!("unexpected OUT_DIR layout: {}", out_dir.display()))?;
    let staged = profile_dir.join("deadbolt-enclave");
    std::fs::copy(&prod_bin, &staged)
        .map_err(|e| format!("copy {} to {}: {e}", prod_bin.display(), staged.display()))?;

    println!("cargo:rustc-env=DEADBOLT_ENCLAVE_SHA256={prod_sha}");
    println!("cargo:rustc-env=DEADBOLT_ENCLAVE_PEER_SHA256={peer_sha}");
    println!(
        "cargo:rustc-env=DEADBOLT_ENCLAVE_STAGED_BIN={}",
        staged.display()
    );
    println!(
        "cargo:rustc-env=DEADBOLT_ENCLAVE_TEST_BIN={}",
        test_bin.display()
    );
    println!("cargo:rustc-env=DEADBOLT_ENCLAVE_TEST_SHA256={test_sha}");
    Ok(())
}

/// Takes the production helper from `<dir>/<target arch>/deadbolt-enclave`
/// (`crates/enclave/scripts/build-enclave.sh`, then signed by the release
/// workflow): it must be a thin Mach-O for the target architecture, and its
/// bytes are pinned exactly as they are, signature included.
#[expect(
    clippy::disallowed_methods,
    reason = "build script reads Cargo's target architecture"
)]
fn copy_prebuilt(dir: &Path, out_bin: &Path) -> Result<(), String> {
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let cpu: u32 = match arch.as_str() {
        "aarch64" => 0x0100_000c,
        "x86_64" => 0x0100_0007,
        other => return Err(format!("no prebuilt Touch ID helper for {other:?}")),
    };
    let src = dir.join(&arch).join("deadbolt-enclave");
    println!("cargo:rerun-if-changed={}", src.display());
    let bytes = std::fs::read(&src).map_err(|e| format!("read {}: {e}", src.display()))?;
    if !is_thin_macho_64(&bytes, cpu) {
        return Err(format!("{} is not a thin {arch} Mach-O", src.display()));
    }
    std::fs::write(out_bin, &bytes).map_err(|e| format!("write {}: {e}", out_bin.display()))
}

fn is_thin_macho_64(bytes: &[u8], cpu: u32) -> bool {
    bytes.len() >= 32
        && bytes[..4] == [0xcf, 0xfa, 0xed, 0xfe]
        && u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) == cpu
}

/// Hashes the opposite-architecture thin helper inside `DEADBOLT_ENCLAVE_PREBUILT`,
/// when present (release builds always ship both `aarch64` and `x86_64` slices
/// there), so universal `deadbolt-enclave` verification pins both slices.
#[expect(
    clippy::disallowed_methods,
    reason = "build script reads Cargo's target architecture"
)]
fn prebuilt_peer_sha256(dir: &Path) -> Result<Option<String>, String> {
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let (peer_arch, peer_cpu): (&str, u32) = match arch.as_str() {
        "aarch64" => ("x86_64", 0x0100_0007),
        "x86_64" => ("aarch64", 0x0100_000c),
        _ => return Ok(None),
    };
    let src = dir.join(peer_arch).join("deadbolt-enclave");
    println!("cargo:rerun-if-changed={}", src.display());
    if !src.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(&src).map_err(|e| format!("read {}: {e}", src.display()))?;
    if !is_thin_macho_64(&bytes, peer_cpu) {
        return Err(format!(
            "{} is not a thin {peer_arch} Mach-O",
            src.display()
        ));
    }
    Ok(Some(sha256_hex(&bytes)))
}

#[expect(
    clippy::disallowed_methods,
    reason = "build script reads optional DEADBOLT_ENCLAVE_SHA256_PEER pin"
)]
fn explicit_peer_sha256() -> Result<Option<String>, String> {
    let Some(raw) = std::env::var("DEADBOLT_ENCLAVE_SHA256_PEER")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };
    let valid = raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'));
    if !valid {
        return Err("DEADBOLT_ENCLAVE_SHA256_PEER must be 64 hex characters".to_string());
    }
    Ok(Some(raw))
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper compiles production and test Secure Enclave binaries"
)]
fn compile_one(
    swift_srcs: &[PathBuf],
    build_rs: &Path,
    plist_path: &Path,
    target_triple: Option<&str>,
    signing_identity: Option<&str>,
    entitlements: Option<&Path>,
    force_rebuild: bool,
    test_mode: bool,
    out_bin: &Path,
) -> Result<(), String> {
    let modified = |path: &Path| std::fs::metadata(path).and_then(|m| m.modified()).ok();
    let dependencies: Vec<&Path> = swift_srcs
        .iter()
        .map(PathBuf::as_path)
        .chain([build_rs, plist_path])
        .chain(entitlements)
        .collect();
    if !force_rebuild
        && let Some(bin_t) = modified(out_bin)
        && dependencies
            .iter()
            .all(|src| modified(src).is_some_and(|t| bin_t >= t))
    {
        return Ok(());
    }

    // scripts/build-enclave.sh compiles the release helper the same
    // way; keep the two in step.
    let mut cmd = Command::new("swiftc");
    cmd.args(["-O", "-parse-as-library"]);
    if let Some(triple) = target_triple {
        cmd.args(["-target", triple]);
    }
    if test_mode {
        cmd.arg("-DDEADBOLT_TEST");
    }
    cmd.args(swift_srcs)
        .args([
            "-Xlinker",
            "-sectcreate",
            "-Xlinker",
            "__TEXT",
            "-Xlinker",
            "__info_plist",
            "-Xlinker",
        ])
        .arg(plist_path)
        .arg("-o")
        .arg(out_bin);

    let out = cmd
        .output()
        .map_err(|e| format!("failed to run swiftc: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "swiftc exited with {}: {}",
            out.status,
            stderr.trim()
        ));
    }

    drop(Command::new("strip").arg(out_bin).status());
    let mut sign_cmd = Command::new("codesign");
    sign_cmd.arg("--force");
    if let Some(identity) = signing_identity {
        sign_cmd.args(["--options", "runtime", "--timestamp"]);
        if let Some(ent) = entitlements {
            sign_cmd.arg("--entitlements").arg(ent);
        }
        sign_cmd.args(["--sign", identity]);
    } else {
        sign_cmd.args(["--sign", "-"]);
    }
    let sign = sign_cmd
        .arg(out_bin)
        .output()
        .map_err(|e| format!("failed to run codesign: {e}"))?;
    if !sign.status.success() {
        let stderr = String::from_utf8_lossy(&sign.stderr);
        return Err(format!(
            "codesign exited with {}: {}",
            sign.status,
            stderr.trim()
        ));
    }
    Ok(())
}

/// The team in "Developer ID Application: Name (TEAM123456)".
fn team_of(identity: &str) -> Option<String> {
    let open = identity.rfind('(')?;
    let team = identity.get(open + 1..)?.strip_suffix(')')?;
    Some(team.to_string())
}

#[expect(
    clippy::disallowed_methods,
    reason = "build script reads Cargo TARGET / RUSTC env to compile the Windows Hello helper"
)]
fn build_windows_hello_helpers(prebuilt: Option<&Path>) -> Result<(), String> {
    let hello_src = PathBuf::from("windows/hello.rs");
    let build_rs = PathBuf::from("build.rs");
    let out_dir =
        PathBuf::from(std::env::var_os("OUT_DIR").ok_or_else(|| "OUT_DIR is not set".to_string())?);
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let target = std::env::var("TARGET").ok();
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    let prod_bin = out_dir.join("deadbolt-hello.exe");
    let test_bin = out_dir.join("deadbolt-hello-test.exe");

    let source = match prebuilt {
        Some(dir) => format!("prebuilt:{}:{arch}", dir.display()),
        None => format!(
            "rustc:{}:{arch}:crt-static",
            target.as_deref().unwrap_or("")
        ),
    };
    let stamp = out_dir.join("deadbolt-hello.source");
    let source_changed = std::fs::read_to_string(&stamp).ok().as_deref() != Some(source.as_str());

    match prebuilt {
        Some(dir) => copy_prebuilt_windows_hello(dir, &arch, &prod_bin)?,
        None => compile_windows_hello(
            &rustc,
            &hello_src,
            &build_rs,
            target.as_deref(),
            &arch,
            source_changed,
            false,
            &prod_bin,
        )?,
    }
    compile_windows_hello(
        &rustc,
        &hello_src,
        &build_rs,
        target.as_deref(),
        &arch,
        source_changed,
        true,
        &test_bin,
    )?;
    std::fs::write(&stamp, &source).map_err(|e| format!("write {}: {e}", stamp.display()))?;

    let prod_bytes =
        std::fs::read(&prod_bin).map_err(|e| format!("read {}: {e}", prod_bin.display()))?;
    let test_bytes =
        std::fs::read(&test_bin).map_err(|e| format!("read {}: {e}", test_bin.display()))?;
    let prod_sha = sha256_hex(&prod_bytes);
    let test_sha = sha256_hex(&test_bytes);

    let profile_dir = out_dir
        .ancestors()
        .find(|dir| dir.file_name().is_some_and(|name| name == "build"))
        .and_then(Path::parent)
        .ok_or_else(|| format!("unexpected OUT_DIR layout: {}", out_dir.display()))?;
    let staged = profile_dir.join("deadbolt-hello.exe");
    // Write to a sibling temp name and rename so running tests or a daemon
    // holding the previous staged copy won't block rebuilds.
    let staged_tmp = profile_dir.join("deadbolt-hello.exe.tmp");
    std::fs::copy(&prod_bin, &staged_tmp).map_err(|e| {
        format!(
            "copy {} to {}: {e}",
            prod_bin.display(),
            staged_tmp.display()
        )
    })?;
    if std::fs::rename(&staged_tmp, &staged).is_err() {
        std::fs::copy(&prod_bin, &staged)
            .map_err(|e| format!("copy {} to {}: {e}", prod_bin.display(), staged.display()))?;
        drop(std::fs::remove_file(&staged_tmp));
    }

    println!("cargo:rustc-env=DEADBOLT_ENCLAVE_SHA256={prod_sha}");
    println!("cargo:rustc-env=DEADBOLT_ENCLAVE_PEER_SHA256=");
    println!(
        "cargo:rustc-env=DEADBOLT_ENCLAVE_STAGED_BIN={}",
        staged.display()
    );
    println!(
        "cargo:rustc-env=DEADBOLT_ENCLAVE_TEST_BIN={}",
        test_bin.display()
    );
    println!("cargo:rustc-env=DEADBOLT_ENCLAVE_TEST_SHA256={test_sha}");
    Ok(())
}

fn copy_prebuilt_windows_hello(dir: &Path, arch: &str, out_bin: &Path) -> Result<(), String> {
    let machine: u16 = match arch {
        "x86_64" => 0x8664,
        "aarch64" => 0xaa64,
        other => return Err(format!("no prebuilt Windows Hello helper for {other:?}")),
    };
    let arch_src = dir.join(arch).join("deadbolt-hello.exe");
    let src = if arch_src.exists() {
        arch_src
    } else {
        dir.join("deadbolt-hello.exe")
    };
    println!("cargo:rerun-if-changed={}", src.display());
    let bytes = std::fs::read(&src).map_err(|e| format!("read {}: {e}", src.display()))?;
    if !is_pe_for_machine(&bytes, machine) {
        return Err(format!("{} is not a {arch} PE executable", src.display()));
    }
    std::fs::write(out_bin, &bytes).map_err(|e| format!("write {}: {e}", out_bin.display()))
}

fn is_pe_for_machine(bytes: &[u8], expected_machine: u16) -> bool {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    let Some(hdr) = bytes.get(pe_off..pe_off.saturating_add(6)) else {
        return false;
    };
    if &hdr[..4] != b"PE\0\0" {
        return false;
    }
    u16::from_le_bytes([hdr[4], hdr[5]]) == expected_machine
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper compiles production and test Windows Hello binaries"
)]
fn compile_windows_hello(
    rustc: &std::ffi::OsStr,
    src: &Path,
    build_rs: &Path,
    target: Option<&str>,
    arch: &str,
    force_rebuild: bool,
    test_mode: bool,
    out_bin: &Path,
) -> Result<(), String> {
    let modified = |path: &Path| std::fs::metadata(path).and_then(|m| m.modified()).ok();
    let winrt_rs = Path::new("windows/winrt.rs");
    let sim_rs = Path::new("windows/sim.rs");
    if !force_rebuild
        && let Some(bin_t) = modified(out_bin)
        && [src, winrt_rs, sim_rs, build_rs]
            .iter()
            .all(|dep| modified(dep).is_some_and(|t| bin_t >= t))
    {
        return Ok(());
    }

    let mut cmd = Command::new(rustc);
    cmd.args([
        "--edition=2024",
        "--crate-type=bin",
        "--crate-name=deadbolt_hello",
        "-C",
        "opt-level=3",
        "-C",
        "strip=symbols",
        "-C",
        "target-feature=+crt-static",
        "-C",
        "link-arg=/DEPENDENTLOADFLAG:0x800",
        "-C",
        "link-arg=/HIGHENTROPYVA",
        "-C",
        "link-arg=/DYNAMICBASE",
        "-C",
        "link-arg=/NXCOMPAT",
    ]);
    if arch == "x86_64" {
        cmd.args(["-C", "link-arg=/CETCOMPAT"]);
    }
    if let Some(triple) = target {
        cmd.args(["--target", triple]);
    }
    if test_mode {
        cmd.args(["--cfg", "deadbolt_test"]);
    }
    cmd.arg(src).arg("-o").arg(out_bin);

    let out = cmd
        .output()
        .map_err(|e| format!("failed to run rustc for deadbolt-hello.exe: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "rustc for deadbolt-hello.exe exited with {}: {}",
            out.status,
            stderr.trim()
        ));
    }
    Ok(())
}

fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}
